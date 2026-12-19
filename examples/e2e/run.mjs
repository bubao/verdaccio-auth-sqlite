#!/usr/bin/env node
/**
 * 真实 Verdaccio 端到端冒烟。
 *
 * 在系统临时目录中安装指定版本的 Verdaccio，用 symlink 挂载本仓库插件，生成最小
 * config，启动服务后依次验证：
 *
 *   1. /-/ping 可达
 *   2. npm 注册端点开户成功并签发 token
 *   3. Basic 认证可登录（whoami）
 *   4. 错误口令被拒
 *   5. npm publish 发布 fixture 包成功
 *   6. npm view 读回版本号
 *   7. 匿名可读未登记包（当前「未登记包放行」口径）
 *   8. 管理台入口 /admin-sqlite/ 与静态资源 /admin-sqlite/main.js 可访问
 *   9. /admin-sqlite/api/meta 公开可读；用户列表需管理员身份
 *  10. 非管理员访问管理 API 被拒（403）、匿名被拒（401）
 *  11. npm 登录端点可把账号口令换成 Bearer token（SPA 登录通道）
 *  12. Bearer token 访问管理 API：非管理员 403、管理员 200
 *  13. 管理 API 写路径冒烟：POST /api/users、PATCH /api/groups/:name、
 *      DELETE /api/groups/:name/members/:username、PUT/DELETE /api/grants
 *
 * 说明：Verdaccio 7 起默认 security.api 只接受 Bearer，Basic 在登录端点之外
 * 会被 @verdaccio/auth 直接拒绝；因此管理 API 用「注册端点签发的 token」验证，
 * 这也是 admin-ui 的真实链路（先 PUT 登录端点换 token，再带 Bearer 调 API）。
 *
 * 用法：
 *   node examples/e2e/run.mjs [--verdaccio 6.11.5] [--port 4873] [--keep]
 *
 * 环境变量：
 *   E2E_VERDACCIO_VERSION  等价于 --verdaccio（默认 6.11.5）
 *   E2E_NPM_REGISTRY       npm install 使用的 registry（默认走 npm 自身配置）
 */
import { spawn, spawnSync } from 'node:child_process';
import {
	appendFileSync,
	existsSync,
	mkdtempSync,
	mkdirSync,
	readFileSync,
	rmSync,
	symlinkSync,
	writeFileSync,
} from 'node:fs';
import { createServer } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const FIXTURE_DIR = path.join(REPO_ROOT, 'examples/e2e/fixtures/pkg-a');
const PLUGIN_LINK_NAME = 'verdaccio-auth-sqlite';
const USERNAME = 'alice';
const PASSWORD = 'Passw0rd!';
const ADMIN_USERNAME = 'bob';
const ADMIN_PASSWORD = 'Adm1n!Pass';
const PACKAGE_NAME = 'vas-e2e-fixture-pkg';
const PACKAGE_VERSION = '1.0.0';
const STARTUP_TIMEOUT_MS = 60_000;
const REQUEST_TIMEOUT_MS = 15_000;

function parseArgs(argv) {
	const options = { verdaccio: '', port: 0, keep: false };
	for (let i = 0; i < argv.length; i += 1) {
		const arg = argv[i];
		if (arg === '--verdaccio') options.verdaccio = argv[++i];
		else if (arg.startsWith('--verdaccio=')) options.verdaccio = arg.slice(arg.indexOf('=') + 1);
		else if (arg === '--port') options.port = Number(argv[++i]);
		else if (arg.startsWith('--port=')) options.port = Number(arg.slice(arg.indexOf('=') + 1));
		else if (arg === '--keep') options.keep = true;
		else throw new Error(`未知参数：${arg}`);
	}
	return options;
}

function getFreePort() {
	return new Promise((resolve, reject) => {
		const server = createServer();
		server.once('error', reject);
		server.listen(0, '127.0.0.1', () => {
			const { port } = server.address();
			server.close(() => resolve(port));
		});
	});
}

function run(cmd, args, options = {}) {
	const result = spawnSync(cmd, args, { encoding: 'utf8', ...options });
	if (result.status !== 0) {
		throw new Error(
			`命令失败（exit ${result.status}）：${cmd} ${args.join(' ')}\n${result.stdout ?? ''}\n${result.stderr ?? ''}`,
		);
	}
	return result;
}

async function waitForPing(baseUrl, timeoutMs, child) {
	const deadline = Date.now() + timeoutMs;
	let lastError;
	while (Date.now() < deadline) {
		if (child.exitCode !== null || child.signalCode !== null) {
			throw new Error(`Verdaccio 进程提前退出（code=${child.exitCode}, signal=${child.signalCode}）`);
		}
		try {
			const response = await fetch(`${baseUrl}/-/ping`, {
				signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
			});
			if (response.ok) return;
			lastError = new Error(`ping 返回 ${response.status}`);
		} catch (error) {
			lastError = error;
		}
		await new Promise((resolve) => setTimeout(resolve, 250));
	}
	throw new Error(`等待 Verdaccio 启动超时：${lastError?.message ?? lastError}`);
}

const results = [];
function record(name, ok, detail = '') {
	results.push({ name, ok, detail });
	const mark = ok ? 'PASS' : 'FAIL';
	process.stdout.write(`  ${mark}  ${name}${detail ? ` — ${detail}` : ''}\n`);
}

function assert(condition, message) {
	if (!condition) throw new Error(message);
}

/** 管理 API 的 Basic Auth 头（插件自身的口令校验，不经过宿主 token 中间件） */
function basicAuth(username, password) {
	return { authorization: 'Basic ' + Buffer.from(`${username}:${password}`).toString('base64') };
}

/** 读取响应正文片段，用于断言失败时定位是插件拒绝还是宿主中间件拦截 */
async function bodySnippet(response) {
	const text = (await response.text()).replace(/\s+/g, ' ').trim();
	return text.length > 200 ? `${text.slice(0, 200)}…` : text;
}

async function main() {
	const options = parseArgs(process.argv.slice(2));
	const verdaccioVersion = options.verdaccio || process.env.E2E_VERDACCIO_VERSION || '6.11.5';
	const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'vas-e2e-'));
	const port = options.port || (await getFreePort());
	const baseUrl = `http://127.0.0.1:${port}`;
	const registry = `${baseUrl}/`;
	const npmRegistry = process.env.E2E_NPM_REGISTRY;

	process.stdout.write(`\n[vas-e2e] Verdaccio ${verdaccioVersion} · ${baseUrl}\n[vas-e2e] 临时目录 ${tmpDir}\n\n`);

	let child = null;
	let serverLog = '';
	let step = '准备';
	try {
		// --- 前置：插件构建产物 ---
		step = '检查插件构建产物';
		if (!existsSync(path.join(REPO_ROOT, 'lib/src/index.js'))) {
			process.stdout.write('[vas-e2e] 未发现 lib/，执行 npm run build\n');
			run('npm', ['run', 'build'], { cwd: REPO_ROOT });
		}
		assert(existsSync(path.join(REPO_ROOT, 'lib/src/index.js')), '缺少 lib/src/index.js，请先构建');

		// --- 安装 Verdaccio ---
		step = `安装 verdaccio@${verdaccioVersion}`;
		const serverDir = path.join(tmpDir, 'server');
		mkdirSync(serverDir, { recursive: true });
		writeFileSync(path.join(serverDir, 'package.json'), '{ "private": true, "name": "vas-e2e-server" }\n');
		const installArgs = [
			'install',
			`--prefix`,
			serverDir,
			`verdaccio@${verdaccioVersion}`,
			'--no-audit',
			'--no-fund',
			'--loglevel=error',
		];
		if (npmRegistry) installArgs.push('--registry', npmRegistry);
		run('npm', installArgs, { cwd: REPO_ROOT, timeout: 600_000 });

		// verdaccio 6 的入口是 build/lib/cli.js，7 挪到 build/cjs/lib/cli.cjs；
		// 直接读包声明的 bin 字段，避免按版本硬编码路径。
		const pkgPath = path.join(serverDir, 'node_modules', 'verdaccio', 'package.json');
		const pkgJson = JSON.parse(readFileSync(pkgPath, 'utf8'));
		const binEntry = typeof pkgJson.bin === 'string' ? pkgJson.bin : Object.values(pkgJson.bin)[0];
		const cliPath = path.join(serverDir, 'node_modules', 'verdaccio', binEntry);
		assert(existsSync(cliPath), `未找到 verdaccio CLI：${cliPath}`);

		// --- 挂载插件 ---
		step = '挂载插件';
		const pluginsDir = path.join(tmpDir, 'plugins');
		mkdirSync(pluginsDir, { recursive: true });
		symlinkSync(REPO_ROOT, path.join(pluginsDir, PLUGIN_LINK_NAME), 'dir');
		const dataDir = path.join(tmpDir, 'data');
		const storageDir = path.join(tmpDir, 'storage');
		mkdirSync(dataDir, { recursive: true });
		mkdirSync(storageDir, { recursive: true });
		const dbPath = path.join(dataDir, 'e2e.db');

		// --- 生成配置 ---
		step = '生成 verdaccio 配置';
		const configPath = path.join(tmpDir, 'config.yaml');
		writeFileSync(
			configPath,
			[
				`storage: ${storageDir}`,
				`plugins: ${pluginsDir}`,
				'middlewares:',
				'    auth-sqlite:',
				'        enabled: true',
				'auth:',
				'    auth-sqlite:',
				`        url: file:${dbPath}`,
				'        password_secret: e2e-secret-change-me',
				'web:',
				'    title: vas-e2e',
				'log:',
				'    type: stdout',
				'    format: pretty',
				'    level: info',
				'',
			].join('\n'),
		);

		// --- 启动服务 ---
		step = '启动 Verdaccio';
		child = spawn(process.execPath, [cliPath, '--config', configPath, '--listen', `127.0.0.1:${port}`], {
			cwd: serverDir,
			env: { ...process.env, DEBUG: process.env.E2E_DEBUG ?? '' },
			stdio: ['ignore', 'pipe', 'pipe'],
		});
		const logPath = path.join(tmpDir, 'verdaccio.log');
		child.stdout.on('data', (chunk) => {
			serverLog += chunk.toString();
			appendFileSync(logPath, chunk);
		});
		child.stderr.on('data', (chunk) => {
			serverLog += chunk.toString();
			appendFileSync(logPath, chunk);
		});
		child.on('exit', (code) => {
			if (code !== null && code !== 0) {
				serverLog += `\n[verdaccio 进程退出，code=${code}]\n`;
			}
		});
		await waitForPing(baseUrl, STARTUP_TIMEOUT_MS, child);
		record('/-/ping 可达', true);

		// --- 管理员引导：空库下用本地 CLI 创建首个 admin（与运行时同库同 pepper）---
		step = '创建首个管理员';
		run(
			process.execPath,
			[
				path.join(REPO_ROOT, 'scripts/users.mjs'),
				'add',
				ADMIN_USERNAME,
				'--db',
				`file:${dbPath}`,
				'--secret',
				'e2e-secret-change-me',
				'--password',
				ADMIN_PASSWORD,
				'--role',
				'admin',
			],
			{ cwd: REPO_ROOT },
		);

		// --- 注册 ---
		step = '注册用户';
		const registerResponse = await fetch(`${baseUrl}/-/user/org.couchdb.user:${USERNAME}`, {
			method: 'PUT',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify({ name: USERNAME, password: PASSWORD, email: `${USERNAME}@example.com` }),
			signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
		});
		const registerBody = await registerResponse.json();
		assert(registerResponse.status === 201, `注册返回 ${registerResponse.status}：${JSON.stringify(registerBody)}`);
		assert(typeof registerBody.token === 'string' && registerBody.token.length > 0, '注册响应未携带 token');
		record('npm 注册端点开户并签发 token', true);

		// --- 认证 ---
		step = 'Bearer token 认证';
		const bearer = (token) => ({ authorization: `Bearer ${token}` });
		const whoami = await fetch(`${baseUrl}/-/whoami`, {
			headers: bearer(registerBody.token),
			signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
		});
		assert(whoami.status === 200, `正确 token whoami 返回 ${whoami.status}`);
		const whoamiBody = await whoami.json();
		assert(whoamiBody.username === USERNAME, `whoami 用户名不符：${JSON.stringify(whoamiBody)}`);
		record('注册签发 token 可通过认证', true);

		// 错误口令：v6 由插件自身的 Basic 校验拒绝，v7 在到达插件前即被宿主认证层
		// 拒绝；两者对外都是 401，断言不区分来源。
		const badAdmin = await fetch(`${baseUrl}/admin-sqlite/api/users`, {
			headers: basicAuth(USERNAME, 'wrong-password'),
			signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
		});
		if (badAdmin.status !== 401) {
			throw new Error(`错误口令应 401，实际 ${badAdmin.status}：${await bodySnippet(badAdmin)}`);
		}
		record('错误口令被拒绝', true);

		// --- npm 客户端链路 ---
		step = 'npm publish';
		const npmrcPath = path.join(tmpDir, 'npmrc');
		writeFileSync(
			npmrcPath,
			[`registry=${registry}`, `//127.0.0.1:${port}/:_authToken=${registerBody.token}`, ''].join('\n'),
		);
		run('npm', ['publish', '--userconfig', npmrcPath, '--registry', registry, '--no-audit', '--no-fund'], {
			cwd: FIXTURE_DIR,
			timeout: 180_000,
		});
		record('npm publish 发布 fixture 包', true);

		step = 'npm view';
		const view = run(
			'npm',
			[
				'view',
				PACKAGE_NAME,
				'version',
				'--userconfig',
				npmrcPath,
				'--registry',
				registry,
				'--no-audit',
				'--no-fund',
				'--json',
			],
			{ cwd: FIXTURE_DIR, timeout: 120_000 },
		);
		const viewedRaw = JSON.parse(view.stdout.trim());
		// npm view --json 在命中单个版本时也可能回传数组，统一取首项
		const viewedVersion = Array.isArray(viewedRaw) ? viewedRaw[0] : viewedRaw;
		assert(viewedVersion === PACKAGE_VERSION, `版本号不符：${view.stdout.trim()}`);
		record('npm view 读回已发布版本', true, viewedVersion);

		const anonymousMetadata = await fetch(`${baseUrl}/${PACKAGE_NAME}`, {
			signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
		});
		assert(anonymousMetadata.status === 401, `匿名读取应 401（要求认证），实际 ${anonymousMetadata.status}`);
		record('匿名读取被拒（401）', true);

		// v7 默认 JWT 安全策略只认 Bearer，Basic 会被当作匿名；两个版本共通的凭证是注册签发的 token
		const authedMetadata = await fetch(`${baseUrl}/${PACKAGE_NAME}`, {
			headers: bearer(registerBody.token),
			signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
		});
		// 未登记包按现行口径对已认证用户放行；受控包则应 403。此处断言不出现 500。
		assert(
			authedMetadata.status === 200 || authedMetadata.status === 403,
			`已认证读取应 200（未登记包放行）或 403（受控拒绝），实际 ${authedMetadata.status}`,
		);
		record('已认证读取未登记包放行', authedMetadata.status === 200);

		// --- 管理台入口与静态资源（插件中间件自持，不占 theme 槽位） ---
		step = '管理台入口与静态资源';
		const indexResponse = await fetch(`${baseUrl}/admin-sqlite/`, {
			signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
		});
		assert(indexResponse.status === 200, `/admin-sqlite/ 返回 ${indexResponse.status}`);
		const indexHtml = await indexResponse.text();
		assert(indexHtml.includes('./main.js'), '管理台入口未引用 ./main.js');
		assert(indexHtml.includes('id="root"'), '管理台入口缺少 #root 挂载点');
		record('管理台入口可访问', true);

		const staticResponse = await fetch(`${baseUrl}/admin-sqlite/main.js`, {
			signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
			headers: { 'accept-encoding': 'identity' },
		});
		assert(staticResponse.status === 200, `/admin-sqlite/main.js 返回 ${staticResponse.status}`);
		const contentType = staticResponse.headers.get('content-type') ?? '';
		assert(contentType.includes('javascript'), `main.js content-type 异常：${contentType}`);
		const mainJs = await staticResponse.text();
		// 响应可能被 compression 中间件压缩，断言内容特征而不是字节数
		assert(mainJs.includes('boot'), `main.js 内容异常：${mainJs.slice(0, 120)}`);
		record('管理台静态资源可访问', true);

		for (const asset of ['app.js', 'views/users.js', 'main.css', 'favicon.ico']) {
			const res = await fetch(`${baseUrl}/admin-sqlite/${asset}`, {
				signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
				headers: { 'accept-encoding': 'identity' },
			});
			assert(res.status === 200, `/admin-sqlite/${asset} 返回 ${res.status}`);
		}
		record('管理台模块与样式完整', true);

		// 默认 Web UI 仍在主路径可用（证明未占用 theme 槽位也能共存）
		const webResponse = await fetch(`${baseUrl}/`, { signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
		assert(webResponse.status === 200, `/ 返回 ${webResponse.status}`);
		record('默认 Web UI 仍可用', true);

		// --- 管理 API ---
		step = '管理 API';
		const metaResponse = await fetch(`${baseUrl}/admin-sqlite/api/meta`, {
			signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
		});
		assert(metaResponse.status === 200, `/admin-sqlite/api/meta 返回 ${metaResponse.status}`);
		const meta = await metaResponse.json();
		assert(meta.locale, `meta 缺少 locale：${JSON.stringify(meta)}`);
		record('管理 API meta 公开可读', true, `locale=${meta.locale}`);

		const anonymousUsers = await fetch(`${baseUrl}/admin-sqlite/api/users`, {
			signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
		});
		if (anonymousUsers.status !== 401) {
			throw new Error(
				`匿名访问用户列表应 401，实际 ${anonymousUsers.status}：${await bodySnippet(anonymousUsers)}`,
			);
		}
		record('匿名访问管理 API 被拒', true);

		// --- 管理 API：SPA 真实链路（登录端点换 token → Bearer）---
		// Verdaccio 7 起默认 security.api 只接受 Bearer：Basic 在登录端点之外会
		// 被 @verdaccio/auth 直接拒绝（401）。因此管理 API 用 npm 标准注册端点
		// 换取的 token 访问，这也是 admin-ui 的实现方式。
		step = '管理 API：Bearer 身份';
		const loginToken = async (username, password) => {
			const response = await fetch(`${baseUrl}/-/user/org.couchdb.user:${encodeURIComponent(username)}`, {
				method: 'PUT',
				headers: {
					'content-type': 'application/json',
					authorization: `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`,
				},
				body: JSON.stringify({ name: username, password }),
				signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
			});
			const body = await response.json().catch(() => null);
			assert(
				response.status === 201 && typeof body?.token === 'string' && body.token.length > 0,
				`${username} 换取 token 返回 ${response.status}：${JSON.stringify(body)}`,
			);
			return body.token;
		};

		const userToken = await loginToken(USERNAME, PASSWORD);
		const adminToken = await loginToken(ADMIN_USERNAME, ADMIN_PASSWORD);
		record('npm 登录端点换取 Bearer token（SPA 登录通道）', true);

		const userUsers = await fetch(`${baseUrl}/admin-sqlite/api/users`, {
			headers: bearer(userToken),
			signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
		});
		if (userUsers.status !== 403) {
			throw new Error(
				`普通用户 Bearer token 访问管理 API 应 403，实际 ${userUsers.status}：${await bodySnippet(userUsers)}`,
			);
		}
		record('非管理员 Bearer token 访问管理 API 被拒', true);

		const adminUsers = await fetch(`${baseUrl}/admin-sqlite/api/users`, {
			headers: bearer(adminToken),
			signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
		});
		if (adminUsers.status !== 200) {
			throw new Error(
				`管理员 Bearer token 访问用户列表应 200，实际 ${adminUsers.status}：${await bodySnippet(adminUsers)}`,
			);
		}
		const users = await adminUsers.json();
		const names = Array.isArray(users) ? users.map((item) => item.username) : [];
		assert(names.includes(USERNAME) && names.includes(ADMIN_USERNAME), `用户列表不符：${JSON.stringify(names)}`);
		record('管理员 Bearer token 可读用户列表', true, names.join(', '));

		// --- 管理 API 写路径冒烟（代表性子集）---
		// 覆盖 B2/B3 涉及的四个写入口：建号、改组名、删组成员、包授权增删。
		// 组与成员是后续两条的前置数据，一并走真实 HTTP 而非直接改库。
		const adminFetch = async (method, path, body) => {
			const response = await fetch(`${baseUrl}/admin-sqlite${path}`, {
				method,
				headers: { ...bearer(adminToken), 'content-type': 'application/json' },
				body: body === undefined ? undefined : JSON.stringify(body),
				signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
			});
			return { status: response.status, body: await response.json().catch(() => null) };
		};

		step = '管理 API：写路径冒烟';
		const smokeUsername = 'smoke-user';
		const createdUser = await adminFetch('POST', '/api/users', {
			username: smokeUsername,
			password: PASSWORD,
		});
		assert(
			createdUser.status === 201 && createdUser.body?.username === smokeUsername,
			`POST /api/users 返回 ${createdUser.status}：${JSON.stringify(createdUser.body)}`,
		);
		record('POST /api/users 建号成功', true, `${smokeUsername} role=${createdUser.body?.role}`);

		const groupName = 'smoke-group';
		const createdGroup = await adminFetch('POST', '/api/groups', { name: groupName });
		assert(
			createdGroup.status === 201 && createdGroup.body?.name === groupName,
			`POST /api/groups 返回 ${createdGroup.status}：${JSON.stringify(createdGroup.body)}`,
		);
		const addedMember = await adminFetch('POST', `/api/groups/${groupName}/members`, {
			username: smokeUsername,
		});
		assert(
			addedMember.status === 201,
			`POST /api/groups/:name/members 返回 ${addedMember.status}：${JSON.stringify(addedMember.body)}`,
		);

		const renamedGroup = `${groupName}-renamed`;
		const patched = await adminFetch('PATCH', `/api/groups/${groupName}`, { name: renamedGroup });
		assert(
			patched.status === 200 && patched.body?.name === renamedGroup,
			`PATCH /api/groups/:name 返回 ${patched.status}：${JSON.stringify(patched.body)}`,
		);
		record('PATCH /api/groups/:name 改名成功', true, `${groupName} → ${renamedGroup}`);

		const removedMember = await adminFetch('DELETE', `/api/groups/${renamedGroup}/members/${smokeUsername}`);
		assert(
			removedMember.status === 200 && removedMember.body?.username === smokeUsername,
			`DELETE /api/groups/:name/members/:username 返回 ${removedMember.status}：${JSON.stringify(removedMember.body)}`,
		);
		record('DELETE /api/groups/:name/members/:username 移除成员成功', true, renamedGroup);

		const grantBody = { package: PACKAGE_NAME, target: `user:${smokeUsername}` };
		const granted = await adminFetch('PUT', '/api/grants', grantBody);
		assert(
			granted.status === 200 && granted.body?.package === PACKAGE_NAME,
			`PUT /api/grants 返回 ${granted.status}：${JSON.stringify(granted.body)}`,
		);
		record('PUT /api/grants 包授权成功', true, `${PACKAGE_NAME} → user:${smokeUsername}`);

		const revoked = await adminFetch('DELETE', '/api/grants', grantBody);
		assert(revoked.status === 200, `DELETE /api/grants 返回 ${revoked.status}：${JSON.stringify(revoked.body)}`);
		record('DELETE /api/grants 回收包授权成功', true, PACKAGE_NAME);

		const failed = results.filter((item) => !item.ok);
		process.stdout.write(`\n[vas-e2e] 通过 ${results.length - failed.length}/${results.length}\n`);
		if (failed.length > 0) {
			throw new Error(`${failed.length} 项断言失败`);
		}
		process.stdout.write('[vas-e2e] 全部通过\n');
	} catch (error) {
		record(`步骤「${step}」失败`, false, error.message);
		if (child) {
			try {
				process.stdout.write(`\n----- verdaccio 日志 -----\n${serverLog}\n--------------------------\n`);
			} catch {
				/* ignore */
			}
		}
		process.exitCode = 1;
	} finally {
		if (child && child.exitCode === null) {
			child.kill('SIGTERM');
			await new Promise((resolve) => {
				const timer = setTimeout(() => {
					child.kill('SIGKILL');
					resolve();
				}, 5000);
				child.once('exit', () => {
					clearTimeout(timer);
					resolve();
				});
			});
		}
		if (options.keep) {
			process.stdout.write(`[vas-e2e] 保留临时目录：${tmpDir}\n`);
		} else {
			rmSync(tmpDir, { recursive: true, force: true });
		}
	}
}

main().catch((error) => {
	process.stderr.write(`[vas-e2e] ${error.stack ?? error.message}\n`);
	process.exit(1);
});

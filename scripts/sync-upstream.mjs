#!/usr/bin/env node
/**
 * 上游版本对比工具（只读报告，基础版）。
 *
 * 检查一组包在本地 Verdaccio 与上游 registry 之间的版本差距，用于评估
 * 「哪些包需要回填 / 已被本地缓存落后」。本脚本不做任何写操作；实际回填可
 * 通过访问本地 registry（触发 uplink 代理缓存）或按需扩展 publish 流程完成。
 *
 * 用法:
 *   node scripts/sync-upstream.mjs \
 *     --local http://localhost:4873 \
 *     --upstream https://registry.npmjs.org \
 *     --package @scope/a --package b [--json] [--fail-on-diff]
 *
 * 状态:
 *   up-to-date       本地 latest 与上游一致
 *   behind           本地 latest 落后于上游
 *   ahead            本地 latest 领先于上游（本地构建或预发版本）
 *   absent-local     本地没有该包（尚未被缓存）
 *   missing-upstream 上游没有该包
 */
import { parseArgs } from 'node:util';

const { values, positionals } = parseArgs({
	options: {
		local: { type: 'string' },
		upstream: { type: 'string', default: 'https://registry.npmjs.org' },
		package: { type: 'string', short: 'p', multiple: true },
		json: { type: 'boolean', default: false },
		'fail-on-diff': { type: 'boolean', default: false },
		help: { type: 'boolean', short: 'h', default: false },
	},
	allowPositionals: true,
});

if (values.help || !values.local) {
	process.stdout.write(
		`用法: sync-upstream --local <url> [--upstream <url>] -p <pkg> [-p <pkg>...] [--json] [--fail-on-diff]\n`,
	);
	process.exit(values.help ? 0 : 1);
}

const packages = values.package ?? positionals;
if (packages.length === 0) {
	process.stderr.write('请至少通过 -p/--package 或位置参数指定一个包名\n');
	process.exit(1);
}

/** 获取 packument（与 npm registry 兼容的元数据文档）；失败返回 null */
async function fetchPackument(base, pkg) {
	const url = `${base.replace(/\/+$/, '')}/${pkg.replace('/', '%2f')}`;
	try {
		const response = await fetch(url, { headers: { accept: 'application/json' } });
		if (!response.ok) {
			return null;
		}
		return await response.json();
	} catch {
		return null;
	}
}

function compare(localDoc, upstreamDoc) {
	if (!upstreamDoc || !upstreamDoc['dist-tags'] || !upstreamDoc['dist-tags'].latest) {
		return 'missing-upstream';
	}
	if (!localDoc || !localDoc['dist-tags'] || !localDoc['dist-tags'].latest) {
		return 'absent-local';
	}
	const local = localDoc['dist-tags'].latest;
	const upstream = upstreamDoc['dist-tags'].latest;
	if (local === upstream) {
		return 'up-to-date';
	}
	// 粗略比较：本地缺少上游 latest 即视为落后（semver 深度比较非本工具目标）
	const localVersions = new Set(Object.keys(localDoc.versions ?? {}));
	return localVersions.has(upstream) ? 'ahead' : 'behind';
}

const results = [];
for (const pkg of packages) {
	const [localDoc, upstreamDoc] = await Promise.all([
		fetchPackument(values.local, pkg),
		fetchPackument(values.upstream, pkg),
	]);
	const status = compare(localDoc, upstreamDoc);
	results.push({
		package: pkg,
		status,
		local: localDoc?.['dist-tags']?.latest ?? null,
		upstream: upstreamDoc?.['dist-tags']?.latest ?? null,
	});
}

if (values.json) {
	process.stdout.write(`${JSON.stringify(results, null, 2)}\n`);
} else {
	process.stdout.write(['package', 'status', 'local', 'upstream'].join('\t') + '\n');
	for (const row of results) {
		process.stdout.write(`${row.package}\t${row.status}\t${row.local ?? '-'}\t${row.upstream ?? '-'}\n`);
	}
}

const hasDiff = results.some((row) => row.status === 'absent-local' || row.status === 'behind');
if (values['fail-on-diff'] && hasDiff) {
	process.exitCode = 1;
}

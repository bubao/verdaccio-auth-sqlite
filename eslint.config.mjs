import js from '@eslint/js';
import globals from 'globals';
import tseslint from 'typescript-eslint';
import prettierConfig from 'eslint-config-prettier';

export default tseslint.config(
	{
		ignores: ['lib/**', 'node_modules/**', 'pnpm-lock.yaml'],
	},
	js.configs.recommended,
	...tseslint.configs.recommended,
	{
		languageOptions: {
			ecmaVersion: 2022,
			sourceType: 'module',
			globals: {
				...globals.node,
				...globals.jest,
			},
		},
	},
	{
		files: ['src/**/*.test.ts'],
		rules: {
			'@typescript-eslint/no-explicit-any': 'off',
		},
	},
	// 管理台前端：无构建原生 ES module，由插件中间件直接伺服
	{
		files: ['**/static/**/*.js'],
		languageOptions: {
			ecmaVersion: 2023,
			sourceType: 'module',
			globals: globals.browser,
		},
	},
	// 关闭与 Prettier 冲突的格式类规则（必须放最后）
	prettierConfig,
);

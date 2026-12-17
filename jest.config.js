module.exports = {
	preset: 'ts-jest',
	testEnvironment: 'node',
	testMatch: ['**/src/**/*.test.ts'],
	collectCoverageFrom: ['src/**/*.ts', '!src/**/__tests__/**'],
	// 发布卡口：全量 100% 覆盖，任何低于阈值的提交都会失败
	coverageThreshold: {
		global: { statements: 100, branches: 100, functions: 100, lines: 100 },
	},
};

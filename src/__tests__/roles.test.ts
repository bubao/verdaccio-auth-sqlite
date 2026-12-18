import { ADMIN_ROLES, ROLES, isAdminRole } from '../roles';

/** 角色常量与判定（插件与管理命令共用的同一份定义） */
describe('roles', () => {
	test('常量集合符合预期', () => {
		expect(ROLES).toEqual(['admin', 'user']);
		expect(ADMIN_ROLES).toEqual(['admin', 'root']);
	});

	test('ROLES 不含历史值 root（只能授予 admin / user）', () => {
		expect(ROLES).not.toContain('root');
	});

	test('isAdminRole 兼容历史 root 别名并拒绝空值', () => {
		expect(isAdminRole('admin')).toBe(true);
		expect(isAdminRole('root')).toBe(true);
		expect(isAdminRole('user')).toBe(false);
		expect(isAdminRole(null)).toBe(false);
		expect(isAdminRole(undefined)).toBe(false);
	});
});

import { ADMIN_ROLES, ROLES, assertRole, isAdminRole } from '../roles';

/** 角色常量与判定（插件与管理命令共用的同一份定义） */
describe('roles', () => {
	test('常量集合符合预期', () => {
		expect(ROLES).toEqual(['admin', 'user']);
		expect(ADMIN_ROLES).toEqual(['admin', 'root']);
	});

	test('assertRole 接受 admin / user', () => {
		expect(() => assertRole('admin')).not.toThrow();
		expect(() => assertRole('user')).not.toThrow();
	});

	test('assertRole 拒绝非法角色（含历史值 root 不能用于授予）', () => {
		expect(() => assertRole('root')).toThrow(/非法角色/);
		expect(() => assertRole('')).toThrow(/非法角色/);
	});

	test('isAdminRole 兼容历史 root 别名并拒绝空值', () => {
		expect(isAdminRole('admin')).toBe(true);
		expect(isAdminRole('root')).toBe(true);
		expect(isAdminRole('user')).toBe(false);
		expect(isAdminRole(null)).toBe(false);
		expect(isAdminRole(undefined)).toBe(false);
	});
});

/**
 * auth-sqlite 管理台入口（原生 ES module，无构建步骤）。
 *
 * 本文件只做装配与启动；实现拆分在 static/ 下：
 *   config.js   运行时配置与导航表
 *   store.js    全局状态与 sessionStorage 凭证
 *   i18n.js     文案查找
 *   api.js      管理 API / npm 登录端点 / 导出下载
 *   dom.js      转义、视图容器、toast、表格与时间格式化
 *   views/*.js  各页面渲染
 *   app.js      事件委托、外壳与启动流程
 *
 * 由插件中间件挂在 `<url_prefix>/admin-sqlite/`，入口 HTML 以
 * `<script type="module" src="./main.js">` 加载；相对 import 由浏览器解析到
 * 同一前缀下的模块。
 */
import { boot } from './app.js';

boot();

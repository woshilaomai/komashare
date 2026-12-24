# KomaShare

**给老师和小型教培机构的密码保护课件/文件分享工具 —— 自托管在 Cloudflare
Workers + R2 上，无需服务器，免费额度就能跑。**

[English README](README.md)

你把一个链接和一个查看密码发给学生，他们就能浏览文件夹、下载文件、把选中的
文件打包成 ZIP 下载，甚至能打开 ZIP 预览、只下载里面的某一个文件。你用单独的
管理员密码登录，上传文件（包括大文件和整个文件夹）、建文件夹、删除文件。
存储桶本身保持私有：所有文件都必须先通过密码验证，才会经 Worker 发出。

## 为什么做这个

- **为课件分享而生，不是通用网盘。** 双密码（查看只读 / 管理员管理）、文件夹
  结构、ZIP 预览 —— 正是小型教培给学生发资料时真正需要的功能。
- **基本免费。** 一个 Worker + 一个 R2 存储桶。Cloudflare 免费额度
  （Workers 每天 10 万次请求、R2 10 GB 存储、流量免费）对小机构绰绰有余。
  具体额度以 Cloudflare 官网定价页为准。
- **零依赖，单文件。** 整个应用就是 `src/worker.js`，一口气能读完，没有构建
  步骤，也没有供应链审计负担。
- **安全优先。** 见[安全说明](#安全说明)。

## 功能

- 查看者 / 管理员双密码登录，HMAC 签名会话 Cookie
- 文件夹浏览 + 面包屑导航，大文件夹分页加载
- 单文件下载、批量打包 ZIP 下载（流式生成，保留文件夹结构）
- ZIP 预览：列出压缩包内容、单独下载其中一个文件（支持 store + deflate；
  兼容老式中文 Windows 工具的 GBK 文件名）
- 管理员上传带进度：拖拽、多文件、整文件夹上传保留路径、大文件分片上传
  （单片失败自动重试，整体失败自动清理）
- 管理员新建文件夹、单删/批量删/整文件夹删
- 中英文界面切换、深色模式、手机可用

## 一键部署

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/YOUR_USERNAME/komashare)

> 把 `YOUR_USERNAME` 换成托管你 fork 的 GitHub 账号。

部署后还需要建一个 R2 存储桶并设置下面三个密钥 —— 没设置之前应用拒绝运行
（默认关闭，没有默认密码）。

## 手动部署

前置条件：Cloudflare 账号、Node.js 18+。

```bash
git clone https://github.com/YOUR_USERNAME/komashare.git
cd komashare

# 1. 建一个私有 R2 存储桶（不要开公开访问和 r2.dev 子域名）
npx wrangler r2 bucket create your-bucket-name

# 2. 配置
cp wrangler.toml.example wrangler.toml
# 编辑 wrangler.toml：填 bucket_name，可选绑定自己的域名

# 3. 设置密钥（两个密码要够长且不同；SESSION_SECRET 用 32 位以上随机字符串）
npx wrangler secret put VIEWER_PASSWORD
npx wrangler secret put ADMIN_PASSWORD
npx wrangler secret put SESSION_SECRET

# 4. 部署
npx wrangler deploy
```

打开部署好的地址，用管理员密码登录、上传资料，然后把地址 + 查看密码发给学生。

本地开发：复制 `wrangler.toml.example` 为 `wrangler.toml`，把开发用密钥写进
`.dev.vars`（已被 git 忽略），然后 `npm run dev`。跑测试：`npm test`。

## 安全说明

- **每个 API 接口都在服务器端校验角色。** 查看者绕过界面直接调用上传/删除
  接口会得到 `403`；界面上藏按钮不是安全边界。
- **会话**是 HMAC-SHA256 签名的 Cookie（`HttpOnly; Secure; SameSite=Lax`，
  7 天过期），角色写在签名内容里，篡改即失效。
- **密码比对**先对两边做 SHA-256 再恒定时间比对摘要，不通过时序泄露密码
  长度或前缀。
- **登录限流：** 同一 IP 10 分钟内失败 10 次，封 15 分钟（尽力而为，按
  Worker 实例计）。想要硬保证，再加一条 Cloudflare 限流规则：*Security →
  WAF → Rate limiting rules*，匹配 `POST /api/login`，如每 IP 10 分钟
  10 次 → 拦截。公开部署时建议必做。
- **CSRF：** 改数据的请求必须带一个跨站表单无法伪造的自定义请求头，
  外加 `SameSite=Lax` Cookie。
- **路径安全：** 所有文件键都校验（禁止 `../`、绝对路径、反斜杠、控制
  字符），每个接口都查。
- **ZIP 防护：** 预览限制压缩包大小、条目数、展开总大小和单条目压缩比
  （防 zip 炸弹）；批量打包限制文件数和总大小。
- **下载**一律 `Content-Disposition: attachment` + `nosniff`，上传的 HTML
  文件无法在你的域名下执行脚本。
- **存储桶保持私有。** 不要开启公开访问或 r2.dev 子域名，文件只能经
  Worker 访问。
- **共享密码模型的边界：** 拿到查看密码的人可以转发。定期轮换查看密码、
  管理员密码与查看密码不同、`SESSION_SECRET` 当密码保管（轮换它会让所有人
  重新登录）。需要按学生分账号或审计日志的话，这个工具不适合，见路线图。

发现漏洞？见 [SECURITY.md](SECURITY.md)。

## 已知限制

- 批量 ZIP：单次最多 500 个文件 / 512 MB（流式生成，store 格式不压缩）。
- ZIP 预览：压缩包最大 64 MB；单条目解出最大 128 MB。ZIP64 和加密压缩包
  不能预览（请直接下载）。
- 单次直传上限 100 MB；更大的文件界面会自动走分片上传。
- 免费额度是 Cloudflare 的规则，重度使用可能需要付费套餐。

## 路线图

- 按学生分账号 / 带过期时间的分享链接
- 跨文件夹搜索
- 管理员下载统计
- ZIP64 预览支持

## 参与贡献

欢迎提 Issue 和 PR —— 见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 许可证

[MIT](LICENSE) © Amancio Brick

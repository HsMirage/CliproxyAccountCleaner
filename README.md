<h1 align="center">CLIProxy Account Cleaner</h1>

<p align="center"><strong>集中查看账号状态与剩余额度，确认异常原因后再批量处理。</strong></p>

<p align="center"><img src="https://img.shields.io/badge/Python-3.10%2B-3378AC?style=flat-square" alt="Python 3.10+"> <img src="https://img.shields.io/badge/UI-Web_%C2%B7_Tk_%C2%B7_CLI-137D78?style=flat-square" alt="UI Web · Tk · CLI"> <img src="https://img.shields.io/badge/Docker-Compose-276ADD?style=flat-square" alt="Docker Compose"></p>

<p align="center"><a href="#首次配置">首次配置</a> &nbsp;·&nbsp; <a href="#开始巡检">开始巡检</a> &nbsp;·&nbsp; <a href="#自动巡检">自动巡检</a> &nbsp;·&nbsp; <a href="#容器部署">容器部署</a></p>

> [!WARNING]
> 模板默认关闭自动巡检，但预设的 401 处理方式是**删除**，额度耗尽时是**关闭**。第一次使用请保持自动巡检关闭，先手动检测并核对结果。永久删除无法在工具里撤销。

## 首次配置

准备好 Python 3.10 或更高版本，以及你有权管理的 CLIProxy 服务地址和管理凭据。下列命令都在仓库根目录执行。

**1. 创建本地配置**　下载源码后，第一次运行时复制[配置模板](config.example.json)。如果已有 `config.json`，直接编辑原文件。

```bash
cp -n config.example.json config.json
```

<details>
<summary>Windows PowerShell 的复制命令</summary>

```powershell
if (!(Test-Path .\config.json)) { Copy-Item .\config.example.json .\config.json }
```

</details>

**2. 填写 `config.json`**　管理端凭据用于访问 CLIProxy，网页密码用于登录本工具，两者请分开设置。

| 配置项 | 怎么填 |
| --- | --- |
| `base_url` | 服务根地址，包含 `http://` 或 `https://`。程序会追加管理接口路径 |
| `token` 和 `cpa_password` | 两处填同一个管理凭据。网页和命令行读取字段的优先级不同 |
| `web_login_username` 和 `web_login_password` | 同时填写独立的登录名和密码。留空或只填一项会免登录 |
| `auto_enabled` | 先保留 `false` |
| `auto_action_401` 和 `auto_action_quota` | 首次试用建议都改成 `仅标记` |

**3. 启动网页**　在独立的 Python 环境中安装依赖并启动。使用 Docker 的读者可以直接跳到[容器部署](#容器部署)。

```bash
python -m pip install requests aiohttp
python CliproxyAccountCleaner.py
```

打开 [本机网页](http://127.0.0.1:8765)，确认会要求登录。点击「刷新账号列表」，看见预期的账号后再开始检测。

<details>
<summary>改用桌面窗口或命令行</summary>

| 使用场景 | 从仓库根目录运行 |
| --- | --- |
| 桌面窗口，需要 Tk | `python CliproxyAccountCleaner.py --desktop` |
| 无桌面环境的交互终端 | `python CliproxyAccountCleaner_cli.py` |
| 只启动网页服务，不自动打开浏览器 | `python CliproxyAccountCleaner.py --no-browser` |

网页模式默认监听 `127.0.0.1:8765`。缺少 `tkinter` 时可以使用网页或命令行模式。

</details>

## 开始巡检

选择「检测401无效」「检测额度」或「检测（401+额度）」。先看状态和错误信息，再决定是否处理。

| 检测结果 | 建议操作 |
| --- | --- |
| 401，授权失效 | 核对授权情况。暂时关闭后可以恢复，确认不再使用才删除 |
| 周额度或 5 小时额度触及阈值 | 等额度恢复后复检，或将账号移入备用池 |
| 超时或网络错误 | 确认服务可达，降低并发数后重试 |

「关闭选中账号」保留账号记录，「恢复已关闭」可重新启用。「备用转活跃」会先检测再启用。操作后刷新列表，核对实际状态。

## 自动巡检

先确认处理动作，再启用自动巡检。[模板](config.example.json)中的间隔为 30 分钟，周额度和 5 小时额度的阈值均为 99%。

- **只看报告**　两个动作都选「仅标记」。401 可改为「删除」，额度耗尽可改为「关闭」或「删除」。
- **保持活跃数量**　设置活跃账号目标数后，优先从备用池补齐。只有允许扫描已关闭账号时，才会继续从中筛选。
- **调整检测速度**　`workers` 控制 401 检测并发，`quota_workers` 控制额度检测并发。出现大量超时时先调低两项。

## 容器部署

[Compose 配置](docker-compose.yml)默认发布宿主机的 `8765` 端口。若只在本机使用，请先把端口映射改为 `127.0.0.1:8765:8765`。检查 `config.json` 已存在且登录名和密码完整，再启动容器。

```bash
docker compose up -d --build
docker compose ps
```

用新的浏览器会话确认登录保护生效。请勿公开上传 `config.json`、账号列表或检测记录。

---

[非商业使用许可](LICENSE) · [网页入口](CliproxyAccountCleaner.py) · [网页实现](cliproxy_web_mode.py) · [命令行入口](CliproxyAccountCleaner_cli.py)

**相关项目**　[AIPlanHub](https://mirageai.vip/aiplanhub/) · 对比编程、图像、视频与音频订阅方案。

# S3 核心兼容性测试（Ceph s3-tests）

以 git submodule（`vendor/s3-tests`）引入上游 Ceph `s3-tests`，对原生 S3 Wasm Worker（`wws-s3.wasm`，通过 `/s3/enable` 挂载在根路径 `/`）运行核心 S3 数据面兼容套件。

## 目录约定（不使用 `/tmp`）

- 测试用例源码：`vendor/s3-tests`（git submodule）
- Python 虚拟环境：`.venv-s3-tests/`（gitignored）
- 服务端项目目录、测试数据、临时文件、pytest 缓存、日志与报告：`.s3-compat-run/`（gitignored，运行时会重建干净的 `project/`）
- 脚本运行时自动把 `TMPDIR` 指向 `.s3-compat-run/tmp`，并清理 `http_proxy`/`https_proxy`/`all_proxy` 环境变量避免本机代理干扰 `127.0.0.1` 请求。

## 一键运行

```bash
scripts/s3-compat/run.sh
```

`run.sh` 会自动初始化 submodule、创建 `.venv-s3-tests` 并安装 `requirements.txt`，重新构建 `wws-s3`（wasm32-wasip1 release）与 `wws`（debug），随后由 `scripts/s3-compat/run.py` 拉起专用端口的独立实例（默认业务 `18088` / admin `18081` / lab `18082`），调用管理接口 `POST /_api/v1/s3/enable` 挂载原生 S3，执行 pytest 后自动关闭该实例。可通过 `--port`/`--admin-port`/`--lab-port` 覆盖端口。

仅调试某个子集（不影响正式核心集判定）：

```bash
scripts/s3-compat/run.sh --filter 'post_object|checksum'
```

手动方式（已完成构建与 venv 后）：

```bash
.venv-s3-tests/bin/python scripts/s3-compat/run.py
```

## 测试范围与显式排除规则（无隐藏跳过）

采集范围限定为 `test_s3.py`、`test_headers.py`、`test_utils.py` 三个核心数据面测试文件；`test_iam.py`、`test_sts.py`、`test_sns.py`、`test_s3select.py`、`test_s3control.py` 五个独立控制面/扩展服务文件不纳入采集，原因逐文件记录在 `core_exclusions.py` 的 `EXCLUDED_FILE_RULES` 并写入报告 `selection_summary.json`。

所有排除规则集中在已提交的 `scripts/s3-compat/core_exclusions.py`，只按固定功能/marker/AST 规则分类，绝不按单次测试成败挑选排除：

1. 上游标准兼容过滤 marker：`fails_on_aws`（上游 README 明确以 `-m 'not fails_on_aws'` 作为 AWS S3 兼容口径）、`fails_on_rgw`（上游标记的 RGW 已知失败/辅助函数缺陷测试）。
2. 非最小闭环功能 marker：Versioning / DeleteMarker、Lifecycle、Object Lock / Retention / Legal Hold、Bucket/User/Role Policy、IAM/STS/OIDC、SSE/KMS 加密、Bucket Logging、Tagging、Website、S3 Select、S3 Control、SNS 通知、Object Ownership、AppendObject、Cloud Tiering、SigV2 Header 签名（已废弃）、虚拟主机寻址、多 Storage Class 等。
3. 函数名规则（`NAME_RULES`）：覆盖上游未打 marker 的 policy、lifecycle、tagging、加密、复制、网站、日志、跨账号等命名测试。
4. AST 静态扫描精确函数名清单：`EXACT_ACL_TESTS`（函数体调用 ACL API、传 `ACL=`/`x-amz-acl` 或依赖匿名访问客户端——ACL 与多账号模型整体未纳入单租户最小闭环）与 `EXACT_VERSIONING_TESTS`（开启/配置 Versioning、指定 `VersionId` 或调用 `list_object_versions` 验证多版本行为）。
5. 已支持扩展功能的显式恢复名单 `SUPPORTED_EXTENDED_TESTS`：针对已实现的 Tagging（桶与对象）、Lifecycle 配置 CRUD 与 `x-amz-expiration` 头、Bucket Policy CRUD，通过 `SUPPORTED_EXTENDED_TESTS` 精确列出 33 个上游测试函数名。对这些名字**只**跳过宽泛的 `tagging`/`lifecycle`/`bucket_policy` 相关功能组 marker 与命名规则（详见 `RESTORABLE_GROUP_RULES`），`EXACT_ACL_TESTS`、版本控制 AST、`fails_on_aws` 等其余规则照常生效（因此依赖 `alt_client` 跨账号签名负向断言的用例仍被排除）。若后续回退导致恢复名单内用例失败，全量核心测试会直接变红暴露，不会被静默跳过。

新增功能（Tagging、最小 Bucket Policy 与 PublicAccessBlock、Lifecycle 过期与碎片清理、配额/锁/故障注入、运行时 S3/OSS 特性开关与 OSS V1/CRC64ECMA/Multi-Range）的详细行为、环境变量与 `POST /_api/v1/s3/enable` 配置字段见 [`vendor/s3/README.md`](../../vendor/s3/README.md)。

## 官方 OSS SDK 与运行时方言开关端到端验证

除核心 s3-tests（当前选中 277 个上游测试，包含 33 个显式恢复的 Tagging/Lifecycle/Policy CRUD 用例）外，还提供用阿里云官方 `oss2` SDK 验证同一 Wasm 实例双方言模拟的脚本：

```bash
.venv-s3-tests/bin/python -m pip install -r scripts/s3-compat/requirements.txt
.venv-s3-tests/bin/python scripts/s3-compat/verify_oss_sdk.py
```

脚本在仓库内 `.s3-compat-run/oss-sdk/` 启动专用端口的 `wws` 并分两个阶段挂载同一个 `s3.wasm` 到根路径 `/`：
1. `profile: "oss"`：使用**原生无改动的 `oss2` V1 客户端**直连（自动校验 `x-oss-hash-crc64ecma` CRC-64/XZ、V1 Header 签名与 `x-oss-*` 头/子资源签名、`OSSAccessKeyId` 预签名 URL、Tagging XML、`x-oss-copy-source`、`x-oss-forbid-overwrite`、PutObject `If-*` 400 `NotImplemented`、不可满足 Range 200 全量返回）。
2. 默认 `profile: "s3"`：使用 `boto3` SigV4 客户端验证标准 S3 行为（无 OSS 响应头），并通过单个请求头 `x-wws-emulate-profile: oss` 在同一实例上即时切换为 OSS 行为。

每次运行都会在 `.s3-compat-run/reports/` 生成可审计文件：

- `collected_tests.json`：采集到的全部测试及真实 pytest markers。
- `selected_nodeids.txt`：实际执行的核心测试 nodeid。
- `excluded_nodeids.json`：每个被排除测试命中的规则与原因（一测试可命中多条规则）。
- `selection_summary.json`：选中/排除计数、按原因聚合的排除分组统计、`pytest_exit_code`。
- `pytest.log`：完整 pytest 输出。

## 相关测试

- Rust 单元与集成测试（含纯 WASI stdio CLI 测试）：`cargo test -p wws-s3`
- 纯 WASI CLI（`s3-wasi`）自测（wasmtime/wasmer 直接跑，不依赖宿主 HTTP 绑定）：

  ```bash
  cargo build -p wws-s3 --no-default-features --features pure-wasi --bin wws-s3-wasi --target wasm32-wasip1 --release
  cp target/wasm32-wasip1/release/wws-s3-wasi.wasm vendor/s3/prebuilt/s3-wasi.wasm
  python3 vendor/s3/scripts/wasi-s3-cli.py --self-test
  ```

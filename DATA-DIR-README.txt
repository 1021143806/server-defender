# 数据目录说明（2026-10-21 整理）

⚠️ 运行时数据在  ./data/        （由 supervisor 的 directory= 决定 cwd）
⚠️ bin/ 只放二进制     （历史上 bin/data/ 是 v3.1.0 迁移前的残留，已删除）

代码逻辑：internal/service/geo.go dataDir()
  优先 DEFENDER_DATA_DIR 环境变量；否则 当前工作目录/data

建议在 supervisor 配置中显式固化数据目录，避免 cwd 变动导致数据漂移：

  environment=HOME="/root",DEFENDER_DATA_DIR="/path/to/app/data"

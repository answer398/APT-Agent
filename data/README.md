# 本地训练数据目录

本目录用于存放 A 榜公开训练场景，仅用于本地开发与评分，不进入 Docker 镜像，也不进入提交包。

将 `train.zip` 解压到本目录 `data/`（压缩包内已含 `train/` 目录），形成如下结构：

```text
data/
└── train/
    ├── A1/
    │   ├── Label.json
    │   ├── Label_Index.json
    │   └── data/
    ├── A2/
    └── A3/
```

解压后可执行：

```bash
make train-test SCENARIO=A2
```

`Label_Index.json` 只提供 `physical_record_id` 到 `filepath + linenumber` 的定位关系，不包含记录正文和答案；`Label.json` 是训练场景的公开真值，包含 `ta_physical_ids`、`physical_id_set`、`storyline_attack_steps` 三个顶层字段，仅用于本地评分。提交的 `predict.json` 只需 `ta_physical_ids` 和 `physical_id_set`。

B 榜共 21 个盲测场景，不随本包发布。

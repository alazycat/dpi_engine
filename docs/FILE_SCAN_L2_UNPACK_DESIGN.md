# L2 递归解包设计（file_scan stage）

> 状态：✅ **已实现**（2026-12-04，四步落地；DEVELOPMENT_PLAN §1.14 有提交级明细）
> 评审修正见 §2.2/§3/§4.2-4.6/§8——预算注册表、raw 防呆、平面名唯一性、事件示例拆分；实现期修正 3 处事实：D6 摘要 API 位置、§4.4 magic 分派字段、§10 构建环境/libarchive 归位
> 前置：`docs/FILE_SCAN_PIPELINE_DESIGN.md` §12 —— L0/L1 已实现，`scan_stage_register/run_all` 注册表就位，`SCAN_STAGE_MAX_DEPTH` 与「stage 可向队列回注子文件」的注释已留在 `src/scan/scan.h`
> 范围：检测链的 **L2 stage**——归档识别、解包、子文件回注扫描；不含 L3 DLP 与 L4 沙箱
> 注：文中代码行号以 2026-12-04 master（`cadba3c`）为准，实现时以符号/函数名为准

## 1. 背景与目标

### 1.1 现状

- 检测链 = `l0`（magic/熵/信誉）→ `l1`（YARA），两者都**只读顶层文件**（`src/scan/scan_l0.c:233`、`scan_yara.c`）。
- 归档内的载荷对现有检测完全不可见：一个 `invoice.zip` 里躺着的 PE，L0 只看到 `application/zip` + 高熵（ARCHIVE 类还被熵检查豁免，`scan_l0.c:30-34`），L1 能否命中全看规则是否为「原始字节包含」写法——规则作者无法对压缩流写出稳定规则。
- 结果事件无父子概念（`scan_output.c` 的 schema 见 pipeline 设计 §4.4）。

### 1.2 目标

| 目标 | 说明 |
|---|---|
| 归档透明化 | zip/tar/7z/rar/gz/bz2/xz 等归档内的常规文件成为独立检测对象，走完整 L0→L1 链 |
| 递归但有界 | 嵌套归档按层递归（默认 3 层），深度/条目数/字节数/膨胀比/时长四重上界 |
| 纵深防御 | 解包产物不重建目录结构、不跟随符号链接、不写归档外路径（zip slip 结构性不可能） |
| 结果可关联 | 子文件事件携带 `parent_file_id`/`sub_id`/`depth`/`parent_entry`，可与父事件 join；子文件自带 md5/sha256 |
| 不破坏既有语义 | 父文件的 verdict/reasons 不受子文件影响（独立事件，见 D3）；pipeline 的 tail/queue/output 通道与 schema 向后兼容 |

### 1.3 收益边界（诚实评估）

- **真收益**：把「压缩投递」这一最常见的恶意载荷投递手法从盲区变为可检测；L3 DLP 也依赖这一层产出。
- **代价**：磁盘 IO 放大（单根文件最多 `unpack_max_bytes=64MB` 额外写入）+ 检测时延放大（一个 256 条目的归档 = 256 次 stage 链）；在风暴场景下队列排空会变长，靠预算上界收口。
- **不解的问题**：
  - 加密条目（AES zip / RAR 加密头）无法解包，只能记录 `archive_encrypted`。**不做**密码字典爆破（不可控成本、无明确收益）。
  - 归档内**目录语义丢失**：产物是平面命名（见 §4.4），扩展名尽量保留（L0 需做扩展名比对），但不还原真实目录树。
  - 不支持自解压 PE 的 stub 后载荷（`archive_read` 不识别偏移 0 之外的归档头）——记 `archive_unsupported` 即止。
  - 不做磁盘配额管理：`output_dir` 所在分区写满时按 §8 降级，不负责清理他人文件。

## 2. 决策记录（待评审）

| # | 决策 | 结论 | 理由 |
|---|---|---|---|
| D1 | 解包引擎 | **libarchive（硬依赖，`archive_dep = dependency('libarchive', required: true)`）** | 单一依赖覆盖 zip/tar/7z/rar/gz/bz2/xz，读侧 API 成熟且对畸形归档有内部保护；自研（zlib + 手写 zip 头解析）只覆盖 zip/gz 且必须自己防炸弹，把攻击面搬进检测器本身，与本项目的「检测器必须比样本更健壮」原则冲突 |
| D2 | 产物形态 | **落盘到私有临时区**，不复用内存缓冲 | stage 契约是「stage 自己打开文件」（`scan_l0.c` 用 `O_RDONLY\|O_NOFOLLOW`），L1 YARA 也按路径打开；改内存态需要同时改 L0/L1/yara 的输入模型，收益为负 |
| D3 | 父子结果关系 | **子文件独立结果事件，父结果不回填** | 回填需要挂起父扫描 / 延迟父事件（排序耦合 + 内存驻留），与 pipeline「不阻塞流水线」（§12 L4 决策）一致；消费方用 `parent_file_id`+`sub_id` 自行 rollup |
| D4 | 回注通道 | **`scan_submit` 函数指针（sink），不直接依赖 `scan_queue.h`** | L2 单测不需要真队列；避免 `scan_l2 → scan_queue` 的模块耦合（DIP）。生产实现由 `file_scan_main` 注入 |
| D5 | stage 顺序 | `l0` → `l1` → `l2` | 解包是链上最贵的一步；便宜的检查先跑完，炸弹归档也能拿到 L0/L1 结论 |
| D6 | 子文件哈希 | **解包时流式计算 md5 + sha256** | L0 的 TI 信誉查表靠 `ctx.md5_hex/sha256_hex`，空值等于放弃压缩包内样本的信誉命中；流式哈希在写盘时顺手完成，零额外 IO。**API 来源**：`common/utils.h`（`struct dpi_md5_ctx`/`dpi_sha256_ctx` + `dpi_md5_init/update/final`、`dpi_sha256_*`、`dpi_digest_to_hex`，`src/common/utils.h:259-321`；`fr_file.c:244-245,385-386` 在用）——零新增依赖（`common/hash.h` 是哈希**表**，不是摘要算法） |
| D7 | 格式范围 | libarchive 读侧支持的 `FILE_TYPE_{ZIP,TAR,GZ,BZ2,XZ,7Z,RAR}`；其余 `FILE_CAT_ARCHIVE` 记 `archive_unsupported` | 与 `file_magic` 的枚举对齐（`src/filexfer/file_magic.h:62-68`，枚举已核实存在）；libarchive 侧 RAR4=`format_rar` 与 RAR5=`format_rar5` 需**都注册**，避免「识别为归档但解不开」的静默黑洞 |

### 2.1 已否决的选项

| 选项 | 否决理由 |
|---|---|
| zlib-only 自研 zip/gz 解包 | 只覆盖两种格式；zip 中央目录/数据描述符/zip64 的边角语义需自行实现并测试，工作量≈libarchive 接入的 3 倍，且炸弹防护仍要自己写 |
| fork/exec 外部 `unzip`/`7z` 子进程 | 引入外部二进制依赖、`/tmp` 与权限语义不可控、超时与僵尸进程管理复杂；二进制路径可能被样本目录污染（PATH 攻击面） |
| 内存内解包 + 改 L0/L1 输入模型 | 需要改三个模块的接口，且大条目内存峰值不可控（32 位地址空间无关，但 64MB×N 不可预测） |
| 父结果回填（子文件命中 → 父 malicious） | 见 D3；额外需要父子状态表与超时兜底 |
| 直接解到 `<restore_output_dir>` 同级目录 | 污染还原目录，会破坏 tail 的 `path_in_restore_dir` 信任前缀语义（`file_scan_main.c:459-481`） |

### 2.2 推论

- 临时区必须与 `output_dir` 同分区（`<output_dir>/l2_unpack/`），避免跨设备拷贝；启动时清理残留（单实例部署已在 pipeline §5 约束）。
- 子文件 `file_id` **沿用根文件 id**，唯一键为 `(file_id, sub_id)`；`sub_id` 由根文件的预算对象单调分配。这样 at-least-once 重扫产生的子事件与首次完全一致（幂等），符合 pipeline §3 的重复扫描容忍策略。
- **预算注册表内聚于 `scan_unpack` 模块**（键 = `root_file_id` → `budget*`，单线程简单链表即可）：stage 契约是 `const struct scan_file_ctx *`，L2 **无法**把新建的 budget 写回调用者的 ctx——因此 `ctx.budget` 字段**仅作为子文件的快路径**（子 ctx 由 L2 构造，天然可写）；顶层文件的预算经由模块内注册表创建与查找，`scan_unpack_release()` 按 `file_id` 查表（评审修正：否则根自身持有的 refcount 永不释放）。
- 预算对象（§4.3）必须比队列条目活得久 → 引用计数，**释放点共两处**：主循环排空循环（常规）与 `scan_unpack_cleanup()`（进程退出兜底，强制回收队列残留子文件持有的 refs 并删除全部存活 root_dir）。

## 3. 威胁模型与对策

| 攻击手法 | 对策 |
|---|---|
| zip bomb（高膨胀比） | 单条目声明大小/压缩后大小 > `unpack_max_ratio`（默认 200）→ 跳过该条目 + reason `archive_bomb_suspected` |
| 累积炸弹（多条目累计） | 根文件全树字节预算 `unpack_max_bytes`（默认 64MB），用尽即停止解包 |
| 膨胀比的实际度量 | libarchive 不暴露单条目压缩后大小，故按「已写字节 / `archive_filter_bytes(a,-1)` 相对条目起点的增量」实时判定（任何格式通用）；**声明大小不参与**（归档头可撒谎） |
| 条目数爆炸（百万小文件） | `unpack_max_entries`（默认 256）截断 |
| 递归嵌套炸弹（zip 套 zip） | `unpack_max_depth`（默认 3，硬上限 `SCAN_STAGE_MAX_DEPTH=8`）；预算跨层共享，不随深度重置 |
| zip slip（`../../etc/passwd`） | **结构性免疫**：从不使用归档内路径，产物统一平面命名 `e<idx>_<sanitized basename>`（§4.4） |
| 绝对路径 / Windows 盘符 / NUL / 超长条目名 | 丢弃原路径；basename 过滤 `/ \ : 控制字符`、去掉前导点，截断到 96 字节并保留扩展名 |
| 符号链接 / 硬链接 / 设备节点 / FIFO | 只处理 `AE_IFREG`；其余计数跳过（`archive_entries_skipped`），不创建任何非普通文件 |
| 解包产物被再次指回真实路径（竞态） | 子文件路径 = 临时区内由本进程 `open(O_CREAT\|O_EXCL\|O_WRONLY, 0600)` 创建的唯一文件名；L0 侧另有 `O_NOFOLLOW`（`scan_l0.c`） |
| 条目声明大小撒谎（头小尾大） | 写盘按实际读取字节计数，超 `unpack_max_entry_bytes` 即截断关闭并记 `archive_entry_truncated` |
| **raw 兜底产生"自拷贝"子文件**（畸形 zip 被 raw 当原样流读出） | **二段式打开**：先 `format_all`（zip/tar/7zip/rar/rar5，**无 raw**）；`next_header` 失败且 magic 判定为 gz/bz2/xz → 带 filter 重开 + `format_raw`；并校验 `archive_filter_count(a) > 0`——无 filter 生效 = 原样流 → 放弃记 `archive_unsupported`（评审修正） |
| 加密归档（隐藏载荷） | 跳过 + `archive_encrypted`（默认升 SUSPICIOUS，可配置） |
| 畸形归档导致 libarchive 崩溃 | 版本锚定（`>= 3.6`）、`archive_read_*` 全部返回值检查、单元测试含截断/畸形样本；崩溃隔离仍在进程级（独立 `file_scan_main`，见 pipeline D1） |
| 磁盘写满 | 解包写失败 → `archive_nospace`，停止解包，进程不停摆 |
| 临时区残留（崩溃） | 启动 sweep `<output_dir>/l2_unpack/*`；预算 refcount 归零时 `rm -rf` 根目录 |
| **优雅退出残留**（SIGQUIT 时队列中已 sink 的子文件未走 release） | `scan_unpack_cleanup()` 兜底：强制释放注册表内全部预算 + `rm -rf` 全部存活 root_dir（幂等）；主循环 cleanup 在 `scan_queue_destroy` **之前**调用（评审修正） |
| **子文件绕过还原目录信任校验是否安全** | 安全且为设计意图：子文件路径是本进程在私有临时区 `open(O_CREAT\|O_EXCL, 0600)` 独占创建的产物，信任根与还原目录不同（还原目录信 `tail` 事件，临时区信本进程），无需也不应走 `path_in_restore_dir` 校验 |
| 队列尖峰（一个归档灌满队列） | sink 返回背压 → 停止解包剩余条目 + `archive_partial`（§8 有诚实说明） |

## 4. 架构

### 4.1 在检测链中的位置

```
file_scan_main 主循环
  tail → queue → process_one(item)
                    │
                    └─ scan_stage_run_all(ctx, result)
                         ├─ l0  magic / 熵 / TI 信誉
                         ├─ l1  YARA
                         └─ l2  解包 ──sink──> queue（子文件，depth+1）
                    scan_output_scan_event / error / timeout
                    scan_unpack_release(item)      ← 预算 refcount / 临时区回收
```

排空循环（`file_scan_main.c` 主循环 `while (scan_queue_pop(...)) process_one(...)`）会顺带消费本轮新入队的子文件，**循环结构无需改动**——树规模由预算上界（条目/字节/深度）收口，单轮排空时长有界。

### 4.2 接口（`src/scan/scan.h` 增量）

```c
#define SCAN_ENTRY_NAME_LEN   128     /* 归档内条目名（已 sanitize） */
#define SCAN_SUB_ID_ROOT      0       /* 顶层文件 */
#define SCAN_DEPTH_MAX        SCAN_STAGE_MAX_DEPTH

struct scan_unpack_budget;            /* 不透明，见 §4.3 */

struct scan_file_ctx {
    /* ... 现有字段不变 ... */
    uint32_t depth;                        /* 0 = 顶层还原文件 */
    uint32_t sub_id;                       /* 根内唯一序号，0 = 顶层 */
    uint64_t parent_file_id;               /* 0 = 顶层（否则 = 根 file_id） */
    char parent_entry[SCAN_ENTRY_NAME_LEN]; /* 直接容器条目名（顶层为 ""） */
    struct scan_unpack_budget *budget;     /* 根文件共享预算；顶层为 NULL */
};

/* 子文件投递（D4：L2 不依赖 scan_queue） */
typedef int (*scan_submit_fn)(const struct scan_file_ctx *child, void *user);
void scan_unpack_set_submit(scan_submit_fn fn, void *user);
```

`scan_file_ctx` 由 `scan_tail`/`file_scan_main` 以 `memset` + 逐字段赋值构造（`file_scan_main.c` 的 `on_restore_line`），新增字段自然为 0 —— 顶层语义即「depth=0 / sub_id=0 / parent_file_id=0 / budget=NULL」。
`scan_queue_push` 是整结构体拷贝（`scan_queue.c`），因此 `budget` 是**裸指针**，其生命周期由 §4.3 的 refcount 保证。

**结果结构体增量（实现核校，原设计遗漏）**：

```c
struct scan_file_result {
    /* ... 现有字段不变 ... */
    int magic_type_id;   /* file_type_id_t；L0 填，0 = 未识别 */
};
```

`magic_name` 是给人看的字符串（`scan_l0.c:243` 直接 `snprintf` 名称），**无法**反查类别或 type_id；而 L2 的形状分派（zip/tar/rar5/gz…）必须用 `file_type_id_t`。三种解法中：反查字符串（无此 API）、L2 重读文件头（与「避免重复读盘」相抵）均不可取，故由 L0 顺手多填一个 int（JSON 输出不变，`magic_type` 仍写 `magic_name`）。

**`ctx.budget` 字段语义（评审修正）**：stage 契约是 `const struct scan_file_ctx *`，L2 无法把新建的预算写回调用者——该字段**只承载子文件**（L2 构造 child 时写入，队列副本随行）；**顶层文件的预算经 `scan_unpack` 模块内部的注册表创建与查找**（键 = `root_file_id`），`ctx.budget` 对顶层恒为 NULL，不用于回传。

### 4.3 预算对象与生命周期（评审修订：模块内注册表）

```c
struct scan_unpack_budget {
    uint64_t root_file_id;    /* 根文件 id（也是临时区目录名 root_dir 尾段） */
    uint64_t deadline_us;     /* 解包预算截止 = 首次解包时刻 + scan_timeout_ms
                                 （独立于 L0 的单文件预算，0 = 不限） */
    uint64_t bytes_left;      /* 全树剩余解包字节 */
    uint32_t entries_left;    /* 全树剩余条目配额 */
    uint32_t sub_id_next;     /* 下一个 sub_id（同时是平面名 idx，全树唯一） */
    uint32_t refs;            /* 引用计数（见下） */
    char root_dir[SCAN_PATH_LEN]; /* <unpack_temp_dir>/<root_file_id>/ */
};
```

**归属与查找**：`scan_unpack` 模块内部维护 `root_file_id → budget*` 注册表（单线程，简单链表；同 id 顺序扫描下不会出现并存的两份）。顶层文件的预算**在 L2 内部创建并登记**，子文件经 `ctx.budget` 直取同一对象。

| 事件 | refs | 说明 |
|---|---|---|
| L2 对根文件首次需要解包 | 0 → 1 | 注册表查无 → 创建对象 + 建 `root_dir` + 登记；根扫描自身持 1 份 |
| 成功 sink 一个子文件 | +1 | 子文件在队列/在扫期间必须让目录活着 |
| 子文件 sink 失败（背压） | 不入队，不 +1 | 计数 `archive_children_dropped` |
| `process_one()` 结束（任何路径：clean/error/timeout） | −1 | 排空循环调 `scan_unpack_release(&item_buf)`；**双路径**：`item.budget != NULL`（子文件）直接用指针，`== NULL`（顶层）按 `item.file_id` 查注册表 |
| refs 归零 | 释放 | 从注册表移除 + `rm -rf root_dir` + `free(budget)`；计数 `tmp_dirs_removed` |

约束与兜底：

- **常规释放点**是主循环排空循环；`process_one` 内部的多个 `return` 分支不负责清理（资源生命周期只有一处）。`scan_unpack_release(NULL)` 与 `budget == NULL` 且查表未命中均为空操作（顶层非归档文件走这条路）。
- **退出兜底**：`scan_unpack_cleanup()` 在进程退出时强制释放注册表内**全部**预算（含 SIGQUIT 时滞留队列的子文件所持有的 refs）并 `rm -rf` 全部存活 root_dir——`file_scan_main` 的 cleanup 必须在 `scan_queue_destroy` **之前**调用它，否则优雅退出会泄漏磁盘（评审修正：原设计仅依赖下次启动 sweep）。

### 4.4 解包算法（伪码）

```
scan_l2_run(ctx, result):                          # stage 入口
    if ctx.depth >= cfg.max_depth: 记 archive_depth_limit; return SUCCESS
    mtype = result->magic_type_id（L0 已填 file_type_id_t；stage 顺序保证 l0 先行）
    if mtype == FILE_TYPE_UNKNOWN: 探头部 magic_sample_kb 自行识别   # 兜底
    if file_magic_get_info(mtype)->category != ARCHIVE: return SUCCESS（静默）
    if mtype 不在支持集: 记 archive_unsupported; return SUCCESS
    budget = (ctx.budget != NULL) ? ctx.budget
           : 注册表查找 ctx.file_id; 未命中 → 新建并登记（refs=1，根持有）
    if budget.entries_left == 0 或 bytes_left == 0: 记 archive_partial; return SUCCESS

    # 打开策略（raw 防呆，实现版）：归档格式永不注册 format_raw，因此
    # 损坏的 zip 只会「读不到头」而不会退化成原样流自拷贝。
    a = archive_read_new(); archive_read_support_filter_all();
    if mtype ∈ {GZ,BZ2,XZ}:  archive_read_support_format_raw
    else:                    format_zip|tar|7zip|rar|rar5     # 注意：无 raw
    archive_read_open_filename(a, ctx.path, 64KB)        # 打不开 → archive_unsupported
    if mtype ∈ {GZ,BZ2,XZ} 且 archive_filter_code(a,0) == ARCHIVE_FILTER_NONE:
        记 archive_unsupported; return SUCCESS           # 无解压 filter = 改名文件
    if 首个 next_header 失败: 记 archive_unsupported       # 格式层损坏（§8 行 2）

    while archive_read_next_header(a, &entry) == ARCHIVE_OK:
        if now_us() > budget.deadline_us: 记 archive_partial; break
        if entries_left == 0: 记 archive_entries_limit; break
        if entry 非 AE_IFREG: skipped++; continue
        if archive_entry_is_encrypted(entry): 记 archive_encrypted; continue
        if 膨胀比 > max_ratio: 记 archive_bomb_suspected; continue
        idx = budget.sub_id_next                         # 全树唯一（评审修正：
        name = flat_name(idx, basename(...pathname))     #  root_dir 是全树共享的
        open root_dir/name (O_CREAT|O_EXCL|O_WRONLY, 0600) → 失败: §8  # 单一平面目录，
        md5/sha256 init (common/hash.h 流式 API)          # 本层序号会 O_EXCL 冲突）
        while archive_read_data(a, buf, 64KB) > 0:
            写盘 + 哈希更新
            if 条目字节 > max_entry_bytes: 截断; 记 archive_entry_truncated; break
            if 全树字节用尽: 记 archive_bomb_suspected; goto done
            if 每 1MB: 时钟检查 → 超时: 记 archive_partial; goto done
        close; 算哈希; budget.sub_id_next++
        child = { .file_id = ctx.file_id, .flow_id = ctx.flow_id,
                  .sub_id = idx, .depth = ctx.depth + 1,
                  .parent_file_id = ctx.file_id, .parent_entry = name,
                  .path = root_dir/name, .size = written,
                  .md5_hex, .sha256_hex, .budget = budget }
        if submit(child) != SUCCESS: dropped++; 记 archive_partial; break   # 背压
    archive_read_free(a)
    return SUCCESS     # 见 §8：L2 的预算问题不冒泡为 -DPI_ETIMEOUT
```

- `flat_name(idx, base)`：`snprintf("%s/e%05u_%s", root_dir, idx, base)`，`base` 已过滤、截断到 96 字节（保留扩展名）；**idx 取自 `budget.sub_id_next`**，跨层全树唯一，成功 submit 后递增。被 `continue` 跳过的条目（非普通文件/加密/膨胀比炸弹）**不占号**；截断或 `goto done` 的半截条目可能占号但不产出事件——无碍：at-least-once 重扫总是以**全新 budget 从 0 重建**整棵树，`(file_id, sub_id)` 的幂等来自「重扫 = 完整重建」，不依赖跨轮序号连续。
- 单文件压缩流（`raw` 格式：gz/bz2/xz）无条目名 → `base = "payload"`（扩展名由 magic 复算，见下）。
- 子文件 `declared_type` 留空：容器内的 MIME 声明无意义；L0 的「声明 vs 实际」比对因此只比扩展名——这正是保留扩展名的原因。
- **子文件不走 `path_in_restore_dir` 校验**：临时区由本进程 `O_EXCL` 独占创建，信任根与还原目录不同（§3 已述）。

### 4.5 结果事件 schema 增量（向后兼容）

顶层事件不变，新增可选字段。**`archive_*` reason 全部记录在父（顶层归档）事件上**——它们是归档自身的属性（评审修正：子事件 reasons 只会来自子文件自己的 L0/L1，示例 ① 为父事件、② 为子事件）：

```json
{"ts":"...","event":"scan","file_id":42,"path":".../invoice.zip","size":48213,
 "md5":"...","sha256":"...","declared_type":"application/zip",
 "magic_type":"ZIP archive","entropy":7.61,
 "verdict":"suspicious","reasons":["archive_bomb_suspected"],"scanner":"l0",
 "scan_us":12100}
```

```json
{"ts":"...","event":"scan","file_id":42,"sub_id":7,"depth":1,
 "parent_file_id":42,"parent_entry":"e00007_payload.exe",
 "path":"/var/log/dpi/file_scan/l2_unpack/42/e00007_payload.exe",
 "size":120832,"md5":"...","sha256":"...",
 "verdict":"malicious","ti_label":"ransom.family","reasons":["high_entropy"],
 "scanner":"l0","scan_us":1830}
```

| 字段 | 语义 |
|---|---|
| `sub_id` | 根内唯一序号；`0` = 顶层文件（顶层事件不带该字段，保持既有 schema 逐字节不变） |
| `depth` | 1 = 直接位于根归档内 |
| `parent_file_id` | = 根 `file_id`（D3：不引入多级父链，rollup 靠 `sub_id`+`parent_entry`） |
| `parent_entry` | 直接容器内的条目名（平面名，全树唯一，可读） |
| `archive_*` reason | 见 §4.6；**只出现在父事件** |

> `scanner` 字段当前硬编码为 `"l0"`（`scan_output.c:322`），本次不改：它是历史字段且无消费方，改动属于独立的 schema 清理项。子事件与顶层事件在 `scanner` 上无差别，区分靠 `sub_id`/`depth`。

### 4.6 L2 自有 verdict 规则

以下 reason 与 verdict 影响均作用于**父（归档）事件**；子事件的 verdict 由子文件自身的 L0/L1 决定。

| reason | 触发 | verdict 影响（父事件） |
|---|---|---|
| `archive_bomb_suspected` | 膨胀比或全树字节预算越界 | **SUSPICIOUS** |
| `archive_encrypted` | 存在加密条目 | **SUSPICIOUS**（`unpack_flag_encrypted=true` 时；默认开） |
| `archive_partial` | 超时 / 背压 / 读错误导致条目未解完 | 仅记录 |
| `archive_entries_limit` | 条目数配额用尽 | 仅记录 |
| `archive_depth_limit` | 到达深度上限 | 仅记录 |
| `archive_entry_truncated` | 单条目字节上限截断 | 仅记录 |
| `archive_unsupported` | 识别为归档但格式不受支持 | 仅记录 |
| `archive_nospace` | 写盘 ENOSPC | 仅记录 |

正常解包**不产生 reason**（避免噪音刷屏）；解包数量体现在 §7 统计与子事件数量上。

## 5. 资源预算

| 项 | 默认 | 说明 |
|---|---|---|
| 单条目字节 | `unpack_max_entry_bytes=16MB` | 超出截断 |
| 全树字节 | `unpack_max_bytes=64MB` | 跨层共享，用尽停止 |
| 条目数 | `unpack_max_entries=256` | 全树共享（防「每层 256 个」的乘法爆炸） |
| 膨胀比 | `unpack_max_ratio=200` | 按声明大小判定 |
| 深度 | `unpack_max_depth=3` | 硬上限 8 |
| 时长 | 复用 `scan_timeout_ms` | 解包预算（首次解包时刻 + `scan_timeout_ms`），跨全树共享，不含 L0/L1 已耗时间。子文件各自的 L0/L1 仍按单文件预算计——最坏上界 ≈ `unpack_max_entries` × `scan_timeout_ms`（默认 256 × 10s ≈ **43 分钟**，常态毫秒级；需硬上界时可改为全树共享，默认不做）。**运维提示**：排空循环期间周期 stats 与 SIGUSR1 响应会被延迟同等量级（单线程） |
| ctx 内存 | 队列条目 ~200B → ~360B | `scan_file_ctx` 新增 4 字段（4+4+8+128+指针）后，`max_queue_depth=4096` 常驻 ~1.5MB（评审补充） |
| 磁盘 | ≤ `unpack_max_bytes` / 同时存在的根树数 | 峰值 ≈ 队列深度 × 单树剩余预算；实际受条目/字节双限 |
| 临时区 | `<output_dir>/l2_unpack/<file_id>/` | 与结果同分区，refcount 归零即删 |

## 6. 配置设计（`[file_scan]` 增量）

```ini
# L2 递归解包（libarchive）。false = 不注册 l2 stage
unpack_enabled = true

# 递归深度（1-8）；1 = 只解一层
unpack_max_depth = 3

# 全树条目配额 / 字节配额
unpack_max_entries = 256
unpack_max_bytes = 67108864

# 单条目字节上限 / 膨胀比上限
unpack_max_entry_bytes = 16777216
unpack_max_ratio = 200

# 加密条目是否升为 SUSPICIOUS
unpack_flag_encrypted = true

# 临时区（默认 <output_dir>/l2_unpack）
# unpack_temp_dir = /var/log/dpi/file_scan/l2_unpack
```

加载模式照抄 `file_scan_main.c:load_config()` 现有 `[file_scan]` 读法（`config_get_uint` + 范围校验）。

## 7. 统计（SIGUSR1 + `stats_interval`）

`archives_identified`、`archives_unpacked`、`archive_children_queued`、`archive_children_dropped`、`archive_entries_skipped`、`archive_bytes_extracted`、`archive_bombs`、`archive_encrypted`、`archive_truncated`、`unpack_errors`、`tmp_dirs_removed`，以及 `unpack_max_depth_seen`。

## 8. 失败与超时策略

| 场景 | 行为 |
|---|---|
| 根文件打不开/读失败（`archive_read_open_filename` 失败：ENOENT/EACCES/IO） | `-DPI_EIO` 冒泡 → 既有 `scan_error` 事件（不改 pipeline §8 语义；L2 排在 L0 之后，L0 刚成功打开过，此路径极罕见） |
| 归档格式层损坏（`archive_read_next_header` 非 OK，且非 gz/bz2/xz 单文件流） | 记 `archive_unsupported`，返回 **SUCCESS**（父文件已被 L0/L1 扫过，不能因解包失败丢掉父结果） |
| 解包中读错误 | 同 `archive_unsupported`，保留已产出子文件 |
| 预算耗尽（字节/条目/时长） | 停止解包，记对应 reason，返回 **SUCCESS** |
| **为什么 L2 不返回 `-DPI_ETIMEOUT`** | pipeline §8 的 `-DPI_ETIMEOUT` 会让主循环写 `scan_timeout` 并**丢弃整条父结果**（`file_scan_main.c:589-596`）。L2 是链尾 stage，父文件的 L0/L1 结论有效，「解包做了一半」属于父文件的备注而非失败——因此记录 reason 并成功返回。这是对 stage 契约的**显式偏离**，需同步写进 `scan.h` 的 stage 契约注释 |
| 队列满（背压） | 停止解包剩余条目 + `archive_partial`。**诚实说明**：与 tail 背压（事件留在磁盘，零丢失）不同，stage 内部无法回退已读流，剩余条目本轮丢失；缓解是 at-least-once 重扫可重来（pipeline §3），且 4096 深度下触发概率极低 |
| 临时区创建失败（EACCES/ENOSPC） | WARN + 不解包（`archive_nospace`），进程继续 |
| 子文件写盘 ENOSPC | 删除半截条目 + 停止解包 + `archive_nospace` |
| 启动 sweep 失败 | WARN，不影响运行（残留目录按 `<file_id>` 命名，下次同 id 不可能复现，仅占磁盘） |
| 优雅退出（SIGQUIT）时队列滞留子文件 | `scan_unpack_cleanup()` 强制回收全部注册表预算 + 删 root_dir（在 `scan_queue_destroy` 之前调用，评审补充） |
| libarchive 版本 < 3.6 | configure 阶段 fail-fast（`dependency('libarchive', version: '>=3.6')`） |

## 9. 测试计划

| 组 | 覆盖 |
|---|---|
| `test_scan_unpack`（新，单测） | 样本**由 libarchive 写 API 在 tmpdir 现场生成**（不引入二进制 fixture）：① zip 三条目全解/子事件字段正确 ② 嵌套 zip 递归 + `depth` 递增 + **平面名跨层无冲突（同 root_dir 全树唯一 idx）** ③ 深度上限截断 ④ 条目数上限 ⑤ 单条目字节上限截断 ⑥ 膨胀比炸弹（全零可压缩条目） ⑦ `../../etc/passwd` 与绝对路径 → 平面化且不出临时区 ⑧ 符号链接/FIFO 条目被跳过 ⑨ 空归档 / 0 字节条目 ⑩ gz 单文件 → `payload` 命名 ⑪ sink 返回背压 → `archive_partial` + dropped 计数 ⑫ 预算 refcount：根扫完但子文件在队 → 目录仍在；全扫完 → 目录消失 ⑬ 非归档文件 → 完全静默（零 reason、零子事件） ⑭ 畸形归档（截断 zip）→ `archive_unsupported` 且父结果不丢、**不产自拷贝子文件**（raw 防呆） ⑮ 顶层 release 查注册表：`ctx.budget==NULL` 的根经 `scan_unpack_release` 正确回收 ⑯ `scan_unpack_cleanup` 强制回收：模拟队列滞留子文件后 cleanup → 目录消失、无泄漏（ASan 复核） |
| `test_scan_unpack_cfg` | 配置上下界钳制（depth>8、ratio=0、bytes=0 的兜底） |
| 既有 `test_scan_*` | 无需改；`test_scan_stage` 增一例「l2 注册后链长度与顺序」 |
| `tests/integration/test_file_scan.sh`（扩展） | 造「zip 内含黑名单 md5 的 PE 样式样本」→ 断言：子事件 `sub_id/depth=1/parent_entry`、子事件 `verdict=malicious`+`ti_label`、父事件仍为原 verdict（D3 回归）、临时区已清空 |

验证口径同 pipeline §10：WSL `grep '^Ok:|^Fail:'` 全绿 + `~/dpi_build_asan` 无新增失败（压缩炸弹样本本身就是 ASan 的好靶子）。

## 10. 实现接线点

| 文件 | 改动 |
|---|---|
| `meson.build`（根） | `archive_dep = dependency('libarchive', version: '>=3.6', required: true, method: 'pkg-config')`；`summary` 增 `'libarchive': archive_dep.found()` |
| `src/scan/meson.build` | `scan_sources` 增 `scan_unpack.c` |
| `src/apps/meson.build` | `file_scan_main` 链接 `archive_dep` |
| `src/scan/scan.h` | 新增 `SCAN_ENTRY_NAME_LEN`/`SCAN_DEPTH_MAX`/`SCAN_SUB_ID_ROOT`/`scan_submit_fn`/`scan_file_ctx` 五个字段；`scan_file_result` 增 `magic_type_id`（§4.2）；stage 契约注释补充 §8 的「L2 预算不冒泡」例外 |
| `src/scan/scan_l0.c` | `identify_and_crosscheck()` 在填 `magic_name` 同处顺手填 `result->magic_type_id = actual->type_id`（`scan_l0.c:243` 附近，一行） |
| `src/scan/scan_unpack.{c,h}` | 新模块：预算对象、sink 注入、解包主循环、`scan_unpack_release()`、启动 sweep、统计 |
| `src/apps/file_scan_main.c` | ① `load_config` 读 §6 键 ② `main` 内 `unpack_enabled` 时 `scan_unpack_init(...)` + `scan_unpack_set_submit(push_child, NULL)` + `scan_stage_register("l2", scan_unpack_run)` ③ 排空循环内 `process_one()` 之后调用 `scan_unpack_release(&item_buf)` ④ cleanup 顺序：`scan_unpack_cleanup()` 在 `scan_queue_destroy` **之前**（§4.3 兜底） ⑤ `output_stats` 增 §7 行 |
| `src/scan/scan_output.c/h` | `scan_output_scan_event` 在 `ctx.sub_id != 0` 时追加 `sub_id/depth/parent_file_id/parent_entry` 四个字段（顶层输出逐字节不变） |
| `config/dpi_engine.conf` | 追加 §6 键 |
| `tests/meson.build` | `test_scan_unpack`（单文件清单，无 unit 子目录）；**步骤 ① 不引入 `archive_dep`**，`archive_dep` 链接从 ② 开始需要 |
| `docs/DEVELOPMENT_PLAN.md` | 追加阶段 12 条目与提交记录 |
| 构建环境 | WSL 已具备：libarchive 3.7.2 + `/usr/lib/x86_64-linux-gnu/pkgconfig/libarchive.pc`（`pkg-config --modversion libarchive` = 3.7.2 自检通过，无需安装）；Windows 侧 MSYS2 直构需 `pacman -S mingw-w64-ucrt-x86_64-libarchive` |

## 11. 分步落地（每步可独立提交/回滚，均带单测）

| 步 | 内容 | 行为变化 | 验证 |
|---|---|---|---|
| ① ✅ | `scan.h`/`scan_file_result` 字段 + sink 接口 + `scan_unpack.{c,h}` 骨架（config/init/cleanup/set_submit/release 空实现、`scan_unpack_run` 返回 SUCCESS）+ L0 填 `magic_type_id` + 主循环 `release`/退出 cleanup 接线 | 零（只多 5 个 0 值字段） | 既有 40 组测试全绿 + `test_scan_unpack` 骨架用例；**无 libarchive 符号 → 本步不引入 meson 依赖** |
| ② ✅ | 单层解包（zip/tar/gz/bz2/xz/7z/rar）+ 平面命名 + 条目过滤 + 子文件入队 + 流式哈希 + **预算注册表/refcount**（评审修正提前：有子文件就必须有生命周期） | 归档开始产生子事件（不递归） | `test_scan_unpack` 19 例（含 ①⑦⑧⑨⑩⑪⑫⑬⑭） |
| ③ | 递归 + 全量预算（深度/条目/字节/膨胀比/时长）+ refcount 注册表生命周期 + 启动 sweep + cleanup 兜底 | 完整能力 | `test_scan_unpack` ②③④⑤⑥⑪⑫⑮⑯ + ASan |
| ④ ✅ | `scan_output` 增子事件字段（`sub_id`/`depth`/`parent_file_id`/`parent_entry`，顶层逐字节不变）+ 集成测试扩展到 22 项（zip 内含黑名单样本 → 子事件字段/恶意判定/父结果不变/临时区清空）+ DEVELOPMENT_PLAN 回写 | 可观测 | `test_file_scan.sh` 22/22；`test_scan_output` 21 例 |

> 步骤边界调整（实现后回写）：预算对象与 `root_file_id → budget*` 注册表随 **②** 落地——一旦开始产出子文件就有 refcount 消费者，再推迟就是死代码（G9）；③ 因此只剩「递归 + 跨层预算 + 启动 sweep」。

## 12. 与 L3 / L4 的衔接

- **L3 DLP**：直接复用 L2 产物（子文件即「已解包的文本候选」），按 `magic_type` 分派抽取；无需再改 ctx。
- **L4 沙箱**：子文件自带 sha256（D6），天然可作为沙箱提交的去重键；`parent_file_id`+`sub_id` 可作为 `correlation_id` 的组合前缀。
- 若后续需要「父级 verdict 汇总」（例如父事件追加 `malicious_children: 2`），只需在 L2 的 refcount 归零回调里写一条 `event=rollup` 事件，**不影响**既有事件与 D3 决策。

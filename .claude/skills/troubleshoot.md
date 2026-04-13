# 故障排查指南

当DPI引擎出现问题时，按照此指南进行系统化诊断和解决。

## 触发条件

- 用户请求故障排查、问题诊断、调试帮助
- 程序崩溃、性能下降、内存泄漏等异常
- 部署或运行时出现错误

## 问题分类与排查流程

### 一、启动失败

#### 症状：DPDK初始化失败

```
EAL: Failed to init hugepages
或
EAL: Failed to attach to shared memory
```

**排查步骤：**

1. **检查大页内存配置**
   ```bash
   cat /proc/meminfo | grep Huge
   # 期望输出:
   # HugePages_Total:    1024
   # HugePages_Free:     1024
   # Hugepagesize:       2048 kB
   ```

2. **检查大页挂载点**
   ```bash
   mount | grep hugetlbfs
   # 期望: nodev on /dev/hugepages type hugetlbfs

   ls -la /dev/hugepages/
   # 检查权限
   ```

3. **修复命令**
   ```bash
   # 配置大页（需要root）
   echo 1024 > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages

   # 挂载大页文件系统
   mkdir -p /dev/hugepages
   mount -t hugetlbfs nodev /dev/hugepages

   # 使用脚本
   ./scripts/setup_hugepages.sh
   ```

#### 症状：网卡绑定失败

```
EAL: Failed to bind device to driver
或
PMD: Failed to initialize port
```

**排查步骤：**

1. **检查网卡状态**
   ```bash
   dpdk-devbind.py --status

   # 检查网卡是否被其他驱动占用
   lspci -k | grep -A 2 -i "ethernet"
   ```

2. **检查DPDK驱动模块**
   ```bash
   # 检查vfio-pci
   lsmod | grep vfio

   # 检查uio
   lsmod | grep uio
   ```

3. **修复命令**
   ```bash
   # 加载驱动模块
   modprobe vfio-pci
   # 或
   modprobe uio_pci_generic

   # 绑定网卡
   dpdk-devbind.py --bind=vfio-pci eth0
   ```

#### 症状：Secondary进程连接失败

```
EAL: Failed to attach to primary process
或
EAL: Cannot find primary process
```

**排查步骤：**

1. **确认Primary进程运行**
   ```bash
   ps aux | grep dpi_main
   # 确认Primary进程存在

   # 检查共享文件前缀
   ls /dev/hugepages/ | grep dpi_engine
   ```

2. **确认file-prefix一致**
   ```bash
   # Primary进程
   ./build/dpi_main --file-prefix=dpi_engine ...

   # Secondary进程必须使用相同前缀
   ./build/file_restore_main --file-prefix=dpi_engine --proc-type=secondary ...
   ```

3. **确认proc-type正确**
   ```bash
   # Secondary进程必须指定
   --proc-type=secondary
   ```

---

### 二、运行时错误

#### 症状：mbuf分配失败

```
MBUF: mbuf allocation failed
或
PMD: No free mbufs available
```

**排查步骤：**

1. **检查内存池状态**
   ```bash
   # 使用testpmd检查
   dpdk-testpmd -c 0x0F -n 4 -- -i
   testpmd> show mempool

   # 查看内存池使用率
   ```

2. **检查大页内存使用**
   ```bash
   cat /proc/meminfo | grep HugePages
   # 比较Total和Free
   ```

3. **修复建议**
   ```c
   // 增加内存池大小
   #define MEMPOOL_SIZE 65536  // 增加此值

   // 增加大页数量
   echo 2048 > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
   ```

#### 症状：Ring队列满

```
RING: Cannot enqueue, ring is full
或
IPC: Message queue overflow
```

**排查步骤：**

1. **检查消费者状态**
   ```bash
   # 确认Secondary进程运行
   ps aux | grep file_restore

   # 检查进程是否阻塞
   top -H -p $(pgrep file_restore)
   ```

2. **检查Ring容量**
   ```bash
   # 如果有调试接口
   ./build/tools/ring_stats
   ```

3. **修复建议**
   ```c
   // 增加Ring容量
   #define IPC_RING_SIZE 65536  // 增加此值

   // 确保为2的幂次方
   ```

#### 症状：流表溢出

```
FLOW: Flow table full
或
FLOW: Cannot create new flow
```

**排查步骤：**

1. **检查当前流数量**
   ```bash
   # 查看日志中的流统计
   grep "active flows" /var/log/dpi/dpi.log

   # 如果有管理接口
   curl http://localhost:8080/stats/flow
   ```

2. **检查流老化配置**
   ```c
   // 确认老化时间合理
   #define FLOW_TIMEOUT_DEFAULT 60  // 秒
   ```

3. **修复建议**
   ```c
   // 增加流表大小
   #define MAX_FLOW_COUNT (1 << 20)  // 100万

   // 调整老化时间
   config_set_int("flow", "timeout", 30);
   ```

---

### 三、性能问题

#### 症状：吞吐量低

**排查步骤：**

1. **检查CPU使用率**
   ```bash
   top -H
   # 确认各核心使用率

   # 检查是否单核心瓶颈
   mpstat -P ALL 1
   ```

2. **检查网卡统计**
   ```bash
   # 使用testpmd
   testpmd> show port stats all

   # 检查丢包
   ethtool -S eth0 | grep drop
   ```

3. **检查NUMA亲和性**
   ```bash
   # 查看NUMA拓扑
   lscpu | grep NUMA

   # 确保进程运行在正确的NUMA节点
   numactl -H
   ```

4. **优化建议**
   ```bash
   # 绑定到正确的NUMA节点
   numactl --cpunodebind=0 --membind=0 ./build/dpi_main ...

   # 调整核心掩码
   ./build/dpi_main -c 0x0F ...  # 使用同一NUMA节点的核心
   ```

#### 症状：延迟高

**排查步骤：**

1. **检查处理路径延迟**
   ```bash
   # 启用延迟统计
   ./build/dpi_main ... -- --enable-latency-stats
   ```

2. **检查日志级别**
   ```bash
   # 生产环境避免DEBUG级别
   grep log_level config/dpi_engine.conf
   # 建议: info 或 warning
   ```

3. **优化建议**
   ```c
   // 减少日志输出
   #define LOG_LEVEL_DEFAULT LOG_INFO

   // 使用批量处理
   #define BURST_SIZE 32  // 增加批量大小
   ```

---

### 四、内存问题

#### 症状：内存泄漏

**诊断步骤：**

1. **使用valgrind检测**
   ```bash
   valgrind --leak-check=full \
            --show-leak-kinds=all \
            --track-origins=yes \
            ./build/dpi_main --simulate

   # 查看泄漏报告
   ```

2. **常见泄漏模式**
   ```c
   // 错误：忘记释放mbuf
   void process_packet(struct rte_mbuf *mbuf) {
       process_data(mbuf);
       // 缺少: rte_pktmbuf_free(mbuf);
   }

   // 错误：提前返回忘记释放
   int process_flow(flow_t *flow) {
       if (error) {
           return -1;  // 忘记释放flow资源
       }
       flow_free(flow);
       return 0;
   }
   ```

3. **修复模板**
   ```c
   void process_packet(struct rte_mbuf *mbuf) {
       if (mbuf == NULL) return;

       // 处理逻辑...

       rte_pktmbuf_free(mbuf);  // 确保释放
   }
   ```

#### 症状：内存越界

**诊断步骤：**

1. **使用AddressSanitizer**
   ```bash
   # 编译时启用
   meson configure build -Denable_asan=true
   ninja -C build

   # 运行会自动检测
   ./build/dpi_main
   ```

2. **常见越界模式**
   ```c
   // 错误：数组越界
   char buffer[64];
   strcpy(buffer, long_string);  // 可能越界

   // 正确：使用安全函数
   strncpy(buffer, long_string, sizeof(buffer) - 1);
   buffer[sizeof(buffer) - 1] = '\0';
   ```

---

### 五、协议识别问题

#### 症状：协议识别失败

**排查步骤：**

1. **检查nDPI版本**
   ```bash
   pkg-config --modversion libndpi
   # 确保版本 >= 5.0
   ```

2. **检查协议配置**
   ```bash
   cat config/protocols.conf
   # 确认需要识别的协议已启用
   ```

3. **调试协议识别**
   ```c
   // 启用协议识别调试
   ndpi_detection_set_bitmask_protocol(detection,
       NDPI_PROTOCOL_BITMASK_ALL);

   // 检查识别结果
   if (flow->protocol == NDPI_PROTOCOL_UNKNOWN) {
       LOG_DEBUG("Protocol not detected for flow %p", flow);
   }
   ```

4. **常见原因**
   - 数据包片段，需要重组
   - 自定义协议需要添加解析器
   - 加密流量无法识别具体协议

---

### 六、IPC通信问题

#### 症状：消息丢失

**排查步骤：**

1. **检查Ring状态**
   ```c
   // 添加调试代码
   struct rte_ring *ring = get_ipc_ring();
   LOG_DEBUG("Ring count: %u, free: %u",
       rte_ring_count(ring),
       rte_ring_free_count(ring));
   ```

2. **检查消息格式**
   ```c
   // 确保消息大小不超过Ring元素大小
   struct ipc_msg {
       uint32_t type;
       uint32_t length;
       uint8_t data[MAX_DATA_LEN];  // 不要太大
   };
   ```

3. **修复建议**
   ```c
   // 使用批量操作
   void *msgs[BATCH_SIZE];
   if (rte_ring_sc_dequeue_bulk(ring, msgs, BATCH_SIZE, NULL) > 0) {
       for (int i = 0; i < BATCH_SIZE; i++) {
           process_msg(msgs[i]);
       }
   }
   ```

---

## 常用诊断命令

### 快速诊断脚本

```bash
#!/bin/bash
# scripts/diagnose.sh

echo "=== DPDK Environment ==="
cat /proc/meminfo | grep Huge
mount | grep huge
dpdk-devbind.py --status

echo "=== Process Status ==="
ps aux | grep dpi

echo "=== Resource Usage ==="
top -b -n 1 | head -20

echo "=== Network Stats ==="
ip link show

echo "=== Logs (Last 50 lines) ==="
tail -50 /var/log/dpi/dpi.log 2>/dev/null || echo "No log file"
```

### 日志分析

```bash
# 查找错误日志
grep -E "ERROR|CRITICAL" /var/log/dpi/dpi.log

# 统计错误类型
grep "ERROR" /var/log/dpi/dpi.log | cut -d':' -f3 | sort | uniq -c

# 实时监控日志
tail -f /var/log/dpi/dpi.log | grep --line-buffered "ERROR\|WARN"
```

### 核心转储分析

```bash
# 启用核心转储
ulimit -c unlimited
echo "/var/dump/core.%e.%p" | sudo tee /proc/sys/kernel/core_pattern

# 分析核心转储
gdb ./build/dpi_main /var/dump/core.dpi_main.12345
(gdb) bt full
```

---

## 输出格式

完成排查后，生成如下报告：

```
## 故障排查报告

**日期**: YYYY-MM-DD HH:MM:SS
**问题描述**: [用户描述的问题]
**严重程度**: [CRITICAL/HIGH/MEDIUM/LOW]

### 诊断过程

1. [检查项1]: 结果
2. [检查项2]: 结果
3. [检查项3]: 结果

### 根因分析

[问题的根本原因]

### 解决方案

1. [解决步骤1]
2. [解决步骤2]

### 验证结果

[修复后的验证结果]

### 预防措施

[防止问题再次发生的建议]
```

## 注意事项

1. **保留现场** - 崩溃时保存核心转储和日志
2. **逐步排查** - 按流程顺序检查，不要跳过步骤
3. **记录变更** - 记录所有修改以便回滚
4. **验证修复** - 修复后必须验证问题是否解决

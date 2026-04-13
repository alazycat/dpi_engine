# 部署前检查清单

在DPI引擎部署到生产环境前，执行以下检查确保系统稳定性和安全性。

## 触发条件

- 用户请求部署前检查
- 用户说 "部署检查"、"发布前检查"、"上线检查"
- 修改了核心模块代码后的首次部署

## 检查执行顺序

### 第一阶段：编译与构建检查

- [ ] **编译无警告**
  ```bash
  rm -rf build && meson setup build -Dbuildtype=release
  ninja -C build 2>&1 | tee build.log
  grep -c "warning:" build.log && echo "存在编译警告" || echo "编译无警告"
  ```

- [ ] **静态分析通过**
  ```bash
  cppcheck --enable=all --std=c11 --error-exitcode=1 src/
  ```

- [ ] **单元测试全部通过**
  ```bash
  ninja -C build test
  ```

- [ ] **覆盖率达标（>=80%）**
  ```bash
  ninja -C build coverage
  # 检查覆盖率报告
  ```

### 第二阶段：配置验证

- [ ] **配置文件存在且格式正确**
  ```bash
  # 检查主配置文件
  test -f config/dpi_engine.conf && echo "主配置存在" || echo "主配置缺失"

  # 检查协议配置
  test -f config/protocols.conf && echo "协议配置存在" || echo "协议配置缺失"

  # 验证配置语法（如果有验证工具）
  ./build/tools/config_validate config/dpi_engine.conf
  ```

- [ ] **敏感配置已参数化**
  - 检查配置文件中无硬编码密码/密钥
  - 环境变量已正确设置

- [ ] **端口配置正确**
  - DPDK端口ID与实际网卡对应
  - 队列数量与CPU核心匹配

### 第三阶段：系统环境检查

- [ ] **DPDK环境就绪**
  ```bash
  # 检查大页内存
  cat /proc/meminfo | grep HugePages_Total
  # 期望: >= 1024 (2MB页)

  # 检查大页挂载
  mount | grep hugetlbfs
  # 期望: /dev/hugepages 挂载点存在

  # 检查DPDK驱动
  dpdk-devbind.py --status
  ```

- [ ] **网卡绑定正确**
  ```bash
  # 确认网卡已绑定到DPDK驱动
  dpdk-devbind.py --status | grep -E "drv=vfio-pci|drv=igb_uio"
  ```

- [ ] **系统资源充足**
  ```bash
  # CPU核心数
  nproc
  # 期望: >= 配置中的worker核心数

  # 可用内存
  free -h
  # 期望: 可用内存 >= 大页内存 + 系统预留

  # NUMA拓扑（多插槽系统）
  lscpu | grep NUMA
  ```

- [ ] **依赖库版本正确**
  ```bash
  # DPDK版本
  pkg-config --modversion libdpdk
  # 期望: >= 21.11

  # nDPI版本
  pkg-config --modversion libndpi
  # 期望: >= 5.0
  ```

### 第四阶段：安全检查

- [ ] **无敏感信息泄露**
  ```bash
  # 扫描代码中的敏感信息
  grep -rn "password\s*=" src/ --include="*.c" || true
  grep -rn "api_key\s*=" src/ --include="*.c" || true
  grep -rn "private_key" src/ --include="*.c" || true
  ```

- [ ] **文件权限正确**
  ```bash
  # 配置文件权限
  ls -la config/
  # 期望: 600 或 640

  # 可执行文件权限
  ls -la build/dpi_main build/file_restore_main
  # 期望: 755
  ```

- [ ] **日志目录权限**
  ```bash
  test -d /var/log/dpi || mkdir -p /var/log/dpi
  ls -ld /var/log/dpi
  # 期望: 运行用户有写权限
  ```

- [ ] **文件还原目录权限**
  ```bash
  test -d /var/dpi_files || mkdir -p /var/dpi_files
  ls -ld /var/dpi_files
  # 期望: 运行用户有写权限
  ```

### 第五阶段：性能验证

- [ ] **内存分配器性能**
  ```bash
  # 验证DPDK内存池创建
  dpdk-testpmd -c 0x0F -n 4 -- -i
  testpmd> show mempool
  ```

- [ ] **网络吞吐基准**
  ```bash
  # 使用testpmd测试线速
  testpmd> show port stats all
  # 期望: 接近线速吞吐
  ```

- [ ] **流表容量测试**
  ```bash
  # 运行流表压力测试
  ./build/tests/perf/test_flow_capacity
  # 期望: >= 100万并发流
  ```

### 第六阶段：进程验证

- [ ] **Primary进程启动测试**
  ```bash
  # 干运行模式启动
  ./build/dpi_main -c 0x0F -n 4 \
      --file-prefix=dpi_engine \
      -- --dry-run \
      -c config/dpi_engine.conf
  ```

- [ ] **Secondary进程启动测试**
  ```bash
  # 在Primary运行后测试
  ./build/file_restore_main -c 0xF0 -n 4 \
      --file-prefix=dpi_engine \
      --proc-type=secondary \
      -- -c config/dpi_engine.conf -o /var/dpi_files
  ```

- [ ] **进程间通信验证**
  ```bash
  # 验证Ring队列创建
  ./build/tools/ipc_test
  ```

### 第七阶段：监控与日志

- [ ] **日志系统配置**
  - 日志级别设置正确（生产环境建议INFO或WARNING）
  - 日志轮转配置完成
  - 日志存储空间充足

- [ ] **监控指标暴露**
  - Prometheus metrics端点可访问（如适用）
  - 健康检查接口可用

- [ ] **告警规则配置**
  - CPU使用率告警阈值设置
  - 内存使用率告警阈值设置
  - 流表容量告警阈值设置

---

## 输出格式

完成检查后，生成如下报告：

```
## 部署前检查报告

**日期**: YYYY-MM-DD HH:MM:SS
**环境**: [生产/测试/开发]
**分支**: [当前Git分支]
**提交**: [当前Git提交哈希]

### 检查结果摘要

| 阶段 | 通过 | 失败 | 警告 |
|------|------|------|------|
| 编译构建 | N | N | N |
| 配置验证 | N | N | N |
| 系统环境 | N | N | N |
| 安全检查 | N | N | N |
| 性能验证 | N | N | N |
| 进程验证 | N | N | N |
| 监控日志 | N | N | N |

### 问题列表

[列出所有失败和警告项]

### 部署建议

- [ ] 可以部署 / 不建议部署
- [ ] 需要解决的问题：[...]
```

## 快速命令

一键执行所有检查：
```bash
# 执行完整部署前检查
./scripts/deploy-check.sh
```

## 注意事项

1. **生产环境必须全部通过** - 所有CRITICAL检查项必须通过
2. **测试环境允许警告** - 警告项可接受但需记录
3. **首次部署需完整检查** - 第一次部署必须执行所有阶段
4. **增量部署可简化** - 仅修改配置时可跳过编译检查

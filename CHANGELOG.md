# PagaLink 更新记录

## v0.1.0

<!-- through: d62c818996c047cda313b33996fca06857d95022 -->

### 连接与路由

- 在一个窗口管理 aTrust、EasyConnect、FortiClient、AnyConnect、Tailscale 和 PagaGateway。各 VPN 独立连接和断开。
- 多个客户使用相同地址时，可在「统一路由」选择首选 VPN，或用不同本地端口分别访问。各 VPN 独立解析域名。
- aTrust 登录时可申请终端授信。网关要求短信验证时，仍由你确认后发送。

### 传输优化

- aTrust 0.1.7 复用上传和下载缓冲，减少持续传输中的重复分配。刷新资源后，按域名和静态 DNS 索引查找匹配项。

### 桌面体验

- 在连接概览或侧栏拖动 VPN，两个列表和托盘菜单会同步调整顺序。
- 更新了应用图标和托盘图标。macOS 菜单栏图标跟随系统着色，Windows 托盘保留蓝色。

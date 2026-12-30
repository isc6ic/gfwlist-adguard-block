# gfwlist-adguard-block

把上游 [gfwlist](https://github.com/gfwlist/gfwlist) 转成 AdGuard Home DNS 屏蔽规则
（`||example.com^`，`@@` 例外转成 `@@||example.com^`），每 3 天 15:00（Asia/Singapore，
即 UTC 07:00，cron `0 7 */3 * *`）由 GitHub Actions 自动更新。

规则文件（在 AdGuard Home 里以 DNS 屏蔽列表 URL 添加）：

```
https://raw.githubusercontent.com/isc6ic/gfwlist-adguard-block/main/gfwlist-adguard-block.txt
```

## 用途与边界

这是给 fake-ip / DNS 劫持架构的**兜底防泄漏**列表：代理核心先接管 DNS，
命中代理规则的域名由核心回 fake IP、不查上游；直连与未命中域名转发给
AdGuard Home 解析；核心规则漏掉的 gfw 域名在 AdGuard 被屏蔽（NXDOMAIN），
不落到本地运营商 DNS。

注意顺序不能反：AdGuard 必须在核心之后作直连上游。若 AdGuard 在核心之前，
它会先回 NXDOMAIN，fake-ip 根本接不到查询，站点直接打不开。

屏蔽本身不等于代理。看到某域名在 AdGuard 日志里被屏蔽，说明核心规则漏了它，
应把域名补进核心规则集，而不是删屏蔽。

节点域名、DoH 引导域名等核心自己要解析的名字，请在 AdGuard 自定义规则里
另加 `@@||域名^` 放行，避免核心启动/重连时解析不了节点。

## 本地运行

```sh
python3 convert.py --pure-gfwlist -o gfwlist-adguard-block.txt
```

`convert.py` 仅用 Python 3 标准库。转换时丢弃无 DNS 等价物的路径/关键词/正则规则，
过滤 `co.uk`、`com.cn` 这类公共后缀，并去掉已被父域名覆盖的子域名。

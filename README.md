# OpenSSL-Crypto — 密码学综合实验

基于 OpenSSL C API 的密码学实验，涵盖 RSA、ECC、数字签名与混合加密。

## 文件

| 文件 | 内容 |
|------|------|
| `ecc.c` | ECC 加密/解密、ECDSA 签名/验签、ECNR (Nyberg-Rueppel) 签名/验签、基点阶验证 |
| `rsa.c` | RSA 加解密（NO_PADDING / PKCS1_PADDING）、BN_mod_exp 手动实现、密钥生成 |
| `submit.c` | RSA+ECC 混合加密方案：RSA 解密携带密钥 → ECC 签名 → ECC 加密 → RSA 公钥加密输出 |

## 技术要点

**ECC（ecc.c，192-bit 曲线）：**
- 椭圆曲线参数化：Weierstrass 方程 `y² = x³ + ax + b (mod p)`
- ECDSA：`r = (kG).x mod n`, `s = (m + rd) / k mod n`
- ECNR：`r = (kG).x + m mod n`, `s = k - rd mod n`
- 加解密：ElGamal 型 ECC，密文 `(kG.x, m × (kR).x mod n)`

**RSA（rsa.c，128-bit 密钥）：**
- 公钥加密/私钥解密、私钥加密/公钥解密四种组合
- PKCS1 与 NO_PADDING 两种填充模式对比
- `BN_mod_exp` 裸 RSA 运算演示底层原理

**混合方案（submit.c，256-bit ECC + 1032-bit RSA）：**
- RSA 解密恢复 ECC 私钥与密文 → ECC 解密恢复明文 → MD5 哈希 → ECC 签名 → ECC 重新加密 → RSA 公钥加密输出
- 兼容 OpenSSL 1.0.x 和 1.1+/3.x 双版本 API

## 编译

依赖 OpenSSL 开发库。在 WSL/Ubuntu 下：

```bash
sudo apt install libssl-dev
gcc ecc.c -o ecc -lssl -lcrypto
gcc rsa.c -o rsa -lssl -lcrypto
gcc submit.c -o submit -lssl -lcrypto
```

## 来源

浙江大学密码学课程（Black White, iceman@zju.edu.cn），用于教学目的。

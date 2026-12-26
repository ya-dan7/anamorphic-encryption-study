# Anamorphic Encryption 学习与复现

个人密码学学习记录：围绕 **Anamorphic Encryption（变形加密）** 读论文、写最小实现、跑安全游戏。

> 所有代码都使用极小的 toy 群（`P=23, G=2, Q=11`），方便手算和观察每一步；**不是安全实现，不要用于真实场景**。

## 这个仓库里有什么

```text
.
├── notes/                  # 中文笔记
│   ├── anamorphic-encryption-in-one-sentence.md
│   └── anamorphic-encryption-paper-notes.md
├── src/                    # 按论文顺序的最小实现
│   ├── step0_basics.py
│   ├── elgamal.py
│   ├── anamorphic_1bit.py
│   ├── naor_yung.py
│   ├── nizk.py
│   ├── naor_yung_zk.py
│   ├── security_game.py
│   ├── anamorphic_chain.py
│   └── receiver_elgamal.py
└── literature/             # AME 相关论文整理表
    └── ame-paper-list.xlsx
```

### 代码导读

| 文件 | 对应内容 | 说明 |
|---|---|---|
| `step0_basics.py` | Python 模运算热身 | 熟悉 `%`、`pow(a,b,m)`、`pow(a,-1,m)`、`random.randrange` |
| `elgamal.py` | 乘法 ElGamal（加密 1 bit） | toy 群上的密钥生成/加解密 |
| `anamorphic_1bit.py` | 论文 §5.1 的 1-bit receiver-AM | 拒绝采样；`aKG` 生成普通 ElGamal 密钥 + PRF 种子 |
| `naor_yung.py` | 论文 §5.2/5.3 的 Naor–Yung 变体 | **故意**用“朴素假证明”，100/100 被独裁者识破，用来说明为什么需要 NIZK |
| `nizk.py` | 理想化 NIZK 黑盒 | **不是真正的零知识证明实现**，只是接口模拟；真正的 NIZK 需另外实现 |
| `naor_yung_zk.py` | 换成模拟器生成假证明 | 0/100 被识破；演示 NIZK 零知识性如何支撑 AME |
| `security_game.py` | Def. 2 的区分游戏 | 量化区分优势；`N=2000` 时 NIZK 版优势约等于 0 |
| `anamorphic_chain.py` | *Sender-Anamorphic Encryption Reformulated*（ASIACRYPT 2023）构造 II | 把比特藏在相邻密文的随机数链里 |
| `receiver_elgamal.py` | *The Self-Anti-Censorship Nature of Encryption*（PoPETs 2023）的 ElGamal 构造 | 接收方被逼交私钥的场景 |

## 运行

依赖：**Python 3.8+**（使用了 `pow(a, -1, m)`），**无第三方库**。

```bash
python src/step0_basics.py
python src/elgamal.py
python src/anamorphic_1bit.py
python src/naor_yung.py
python src/naor_yung_zk.py
python src/security_game.py
python src/anamorphic_chain.py
python src/receiver_elgamal.py
```

## 可复现的结果

在 toy 群上的典型输出（会随随机种子和运行略有波动）：

```text
elgamal.py              -> ElGamal 正确性 OK
anamorphic_1bit.py      -> OK 平均尝试次数 ≈ 2.2
naor_yung.py            -> 变形模式被识破 100/100   （故意露馅的反例）
naor_yung_zk.py         -> 变形模式被识破 0/100
security_game.py        -> 露馅版 优势 ≈ +1.000；NIZK 版 优势 ≈ 0
anamorphic_chain.py     -> 构造 II OK
receiver_elgamal.py     -> 构造 OK
```

## 局限与说明

- toy 群 `P=23, Q=11` 只用于验算，真实方案需要 2048-bit 级别的群或格。
- `nizk.py` 是理想化黑盒，不是真正的 NIZK；`naor_yung.py` 的朴素证明是**故意有漏洞**的反例。
- 代码是学习/复现，不是生产级实现；没有做常数时间、侧信道防护。
- `anamorphic_1bit.py` 用 SHA-256 模拟 PRF；toy 群里平均尝试次数会因密钥/群小而有波动。
- 论文中的 sender 侧、LWE/Dual-LWE 构造未在此仓库实现（只做了部分接收侧/构造）。

## 论文

- Persiano, Phan, Yung. *Anamorphic Encryption: Private Communication against a Dictator.* EUROCRYPT 2022. [ePrint 2022/639](https://eprint.iacr.org/2022/639)
- Wang, Chen, Huang, Yung. *Sender-Anamorphic Encryption Reformulated: Achieving Robust and Generic Constructions.* ASIACRYPT 2023. [ePrint 2023/1828](https://eprint.iacr.org/2023/1828)
- *The Self-Anti-Censorship Nature of Encryption: On the Prevalence of Anamorphic Cryptography.* PoPETs 2023. [ePrint 2023/434](https://eprint.iacr.org/2023/434)
- *Anamorphic Encryption, Revisited.* EUROCRYPT 2024. [ePrint 2023/249](https://eprint.iacr.org/2023/249)

更多论文见 `literature/ame-paper-list.xlsx`。

## License

MIT（见 `LICENSE`）。笔记和论文整理为个人学习记录；论文版权归原作者所有。

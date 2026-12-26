# 《Anamorphic Encryption: Private Communication Against a Dictator》精读笔记

Persiano, Phan, Yung. EUROCRYPT 2022, LNCS 13276, pp. 34–63.
本地文件：`密码学\2022 Anamorphic Encryption Private Communication Against a Dictator.pdf`（30 页）

---

## 0. 一句话

如果独裁者同时拿到接收方的公钥、私钥和全部密文，还能不能藏一条消息？本文说：能，而且**不用发明新方案**——只要证明某些**已有**的标准方案（Naor–Yung、Regev LWE、Dual LWE）天然带一个"隐藏的第二信道"。这就是 anamorphic encryption（变形加密）。

---

## 1. 引言：密码学有两个"社会性"假设（pp. 1–4）

作者把现代密码学的安全拆成两层：

- **计算层**：单向函数、随机性、陷门——锚定在"自然法则/计算复杂度"上，独裁者改不了。
- **规范层（normative prescription）**：社会规范，违法会被惩罚，所以"没人会强迫你交出私钥"。

两个隐含假设正好落在规范层：

1. **receiver-privacy**：接收方 Bob 的私钥不会被泄露/被逼交出。一旦交出，按定义任何密文都能解——"看似不可能"。
2. **sender-freedom**：发送方 Alice 自由选择要加密的消息。没有它，"Alice 发给 Bob 的消息"就没有语义。

独裁者场景下这两条同时失效：执法机关有"合法"权力索要私钥；异见者被逼着发出指定内容的声明。而规范不是自然法则，可以被"新的社会秩序"改写——**这恰恰是独裁者会做的事**。

由此推出一个**方法论约束**（全文最关键的一句，p. 3）：

> Addressing the needs of privacy ... cannot be achieved by introducing **new** constructions that would immediately be ruled as illegal, but rather by showing that **existing** constructions can be adapted.

即：任何"看起来像新方案"的东西都可以被立法禁掉，所以**方案本身、密钥、密文都必须与正常使用不可区分**。

补充一个精确化：论文明确区分了"被迫发消息"和"被冒充"（impersonation）。如果敌人既能选消息又能选随机数，Alice 没有任何腾挪空间（等于敌人拿她手机）。本文的威胁模型是：**敌人选消息 m、让 Alice 自己算密文 ct，事后要求她交出随机数 R**，并且可能对 R 做单向哈希后处理，防止把消息塞进随机数里。这个"要交随机数"的设定，正是后面所有定义的形状来源。

---

## 2. 相关工作：为什么现有工具都不行（pp. 5–8）

| 方向 | 代表 | 为什么挡不住独裁者 |
|---|---|---|
| Key escrow / Fair cryptosystem / Clipper | Micali, Clipper'93 | 都需要可信第三方/可信硬件；独裁者自己当那个第三方 |
| ARLEAS（滥用 resistant 的执法访问系统） | Green–Kaptchuk–Van Laer, EUROCRYPT'21 | 引入了 judiciary（司法）角色，但独裁国里司法不独立；且**仍然依赖 receiver-privacy 与 sender-freedom** |
| Deniable encryption | Canetti–Dwork–Naor–Ostrovsky, CRYPTO'97 | 只允许敌人在**传输之后**接触发送者来伪造随机数；原文就说明"事前要求发特定消息"时不可能 |
| Kleptography | Young–Yung | 方向相反：把后门**送给**独裁者 |
| Steganography / Chaffing-and-Winnowing | Rivest'98 | 大规模部署困难；且独裁者可以连 MAC 密钥一起要走，隐写内容直接暴露 |
| Public-key steganography | von Ahn–Hopper'04, Horel et al.'19 | 需要不可篡改的公共随机串，或需要交互式密钥交换（有延迟、带宽只有 O(log λ/λ)） |

这一节的论证结构是：**"别的路都堵死了，只剩一条：让标准方案的密文本身就带第二信道。"**

---

## 3. 核心思想：一把公钥、两把私钥（pp. 9–11）

天真的想法（论文自己否掉了）：ct' = (ct, R)，R 是另一条消息的密文。问题不在于不可区分（PRF 能保证），而在于**"为什么要多带一个随机串"本身就可疑**——正常用户没有动机这么做。独裁者只要规定"密文必须逐字节符合标准格式"，这条信道就没了。

于是要求升级为：

- **normal 公钥**：普通公私钥对。
- **anamorphic 公钥** aPK：对应**两把**私钥——normal 私钥 aSK 和 **double key** dkey。aSK 交出去不心疼；dkey 只给可信的对方。
- 用 aPK 加密的密文同时携带 m0（aSK 可解，给独裁者看）和 m1（只有 dkey 可解）。
- **不可区分性**：aPK 与普通公钥不可区分；anamorphic 密文与普通密文不可区分（**即使敌人手里有 aSK**）。

于是"我们能造出 AME 吗"被换成了更强的问题：

> **Is any of the existing encryption schemes also Anamorphic?**

这是全文的技术主张：不是"新方案多强"，而是"老方案本来就有这个性质，只是没人注意到"。

---

## 4. Receiver-Anamorphic Encryption：语法与安全（pp. 11–17）

### 4.1 语法（Def. 1）

一个 Receiver-AM 是普通三元组 (KG, Enc, Dec) 加上 anamorphic 三元组 (aKG, aEnc, aDec)：

- aKG(1^λ) → (aPK, aSK, dkey)
- aEnc(dkey, m0, m1) → act
- aDec(dkey, act) → m1

### 4.2 四种模式（Fig. 1，p. 13）——这张表要背下来

| 模式 | 密钥 | 加密 | 解密 | 谁在用 |
|---|---|---|---|---|
| normal | KG | Enc | Dec | 不知情的 Charlie |
| anamorphic + normal encryption | aKG | Enc | Dec | 不知道 Bob 用了变形模式的 Charlie |
| anamorphic + normal decryption | aKG | aEnc | Dec | 独裁者拿 aSK 解 Alice 的密文，只看到 m0 |
| fully anamorphic | aKG | aEnc | aDec | Alice 用 dkey 解出 m1 |

关键工程细节：**Bob 不能通知所有人改用 aEnc**，那等于自曝。所以必须保证"用普通 Enc + aPK 加密的密文也能被 Dec/aSK 正确解开"——否则"解不开"本身就是"这把公钥是 anamorphic 的"铁证。

### 4.3 安全定义（Def. 2）

两个游戏，独裁者 D 都拿到**公钥和私钥**：

- `NormalGame`：(PK, SK) ← KG；D 发 (m0, m1)，收到 ct = Enc(PK, m0)。
- `FullyAGame`：(aPK, aSK, dkey) ← aKG；D 发 (m0, m1)，收到 ct = aEnc(dkey, m0, m1)。

要求：对任意 PPT D，两个游戏的输出分布不可区分。再加上 (1) AME 本身 IND-CPA；(2) 对每个 m̂，由 aEnc(·, m̂, ·) 导出的对称方案是正确可解的。

**注意定义里没有直接要求 m1 保密**。作者的辩护：不可区分性 + IND-CPA 就够——这正是定理 1 的内容。

### 4.4 为什么"没要求"却"够用"（Lemma 1、2 + Thm 1）

- **Lemma 1**：`aneGame`（用 aKG 生成密钥，但用普通 Enc 加密）与 `NormalGame` 不可区分。证明：让 D 当中间人，D 收到哪一对密钥就原样转发给敌手 A，A 的视图恰好对应其中一个游戏。
- **Lemma 2**：由传递性，`FullyAGame ≈ aneGame`。
- **Thm 1**：fully anamorphic 模式（即对称方案 fAME_m̂）是 IND-CPA 的，**即使敌手有 (aPK, aSK)、只是没有 dkey**。
  证明是标准混合：把 aEnc(dkey, m̂, ·) 的预言机换成 Enc(aPK, m̂)，用 Lemma 2 说这一步不可区分；而替换后的混合游戏与挑战位 η 无关，于是两边的优势抵消。

这段是全文逻辑上最"划算"的地方：**只证一个"模式不可区分"，就免费得到"隐藏消息确实保密"**。因为如果 m1 能被解出来，敌手就能靠它区分两个游戏（normal 模式下密文里根本没有 m1 的影子）。

---

## 5. 构造一：rejection sampling（1bit，pp. 17–18）

- aKG：跑 E.KG 得 (PK, SK)，再随机取 PRF 种子 K。aPK = PK，aSK = SK，**dkey = (PK, K)**。
- aEnc(dkey=(PK,K), m0, m1∈{0,1})：反复采样 ct ← Enc(PK, m0)，直到 F(K, ct) = m1，输出这个 ct。
- aDec(dkey, act) = F(K, act)。

为什么安全：输出分布是"m0 的密文中被 PRF 选中为 m1 的那一半"，与均匀密文在计算上不可区分（F 是 PRF，K 保密）。期望 2 次采样；要藏 l 位则期望 2^l 次，所以 l = O(log λ)，带宽率 O((log λ)/λ)。

**值得记的洞见**：这个技术原本是 Bellare–Paterson–Rogaway 的 **biased-ciphertext attack**（用来往密文里塞后门、偷私钥，服务于独裁者）。同一把刀，反过来用就是抗独裁者的信道。作者在 p. 17 明说了这一点，是全文最漂亮的一句伏笔。

另外：1bit 的安全性**不依赖 sender-freedom**——Alice 被迫加密 m 并交随机数时，仍能塞进 1 位。但代价是 Alice 和 Bob 必须**事先共享 K**。

---

## 6. 构造二：Naor–Yung 给出带宽率 1 的 Receiver-AM（pp. 18–22）

### 6.1 先回顾 NY（CPA → CCA）

NY.PK = (PK0, PK1, Σ)，NY.SK = SK0。加密：ct0 = Enc(PK0, m; r0)，ct1 = Enc(PK1, m; r1)，再用 NIZK Π 证明"两条密文加密同一消息"，密文 = (ct0, ct1, π)。解密：验 π，再解 ct0。

### 6.2 变形版本 NY（这是本文的贡献）

- **aKG**：PK0、PK1 正常生成；但 Σ 不是随机串，而是**模拟器 S0(1^λ) 的输出**，同时保留 aux。aSK = SK0，**dkey = (PK0, PK1, SK1, aux)**。
- **aEnc(dkey, m0, m1)**：ct0 = Enc(PK0, m0)，ct1 = Enc(PK1, m1)，π ← **模拟器 S1**（对"两密文同消息"这个**假命题**造一个能过验证的证明）。
- **aDec(dkey, act)**：用 SK1 解 ct1 得 m1。

于是：独裁者拿 SK0 解 ct0 得 m0，且 π 能过验证（NIZK 的模拟器对任意命题都能产出可验证的证明），看不出破绽；Bob 用 SK1 解 ct1 得 m1。带宽率 **1**（|m1| = |m0|），零延迟。

### 6.3 证明骨架

- **Lemma 4**：`aneG`（Σ 与 π 都由模拟器产生）与 `NormalGame`（真随机 Σ、真证明）不可区分 ⟸ NIZK 的零知识性（把区分者变成攻击 ZK 的敌手）。
- **Lemma 5**：`aneG` 与 `FullyAGame`（ct1 里换成 m1）不可区分 ⟸ E 的 IND-CPA（把区分者变成攻击 IND-CPA 的敌手）。
- 两者相加即 Def. 2。

### 6.4 去掉"预共享 dkey"的代价

dkey 里真正需要秘密共享的只有**模拟器 S0 的随机种子**（PK0、PK1 是公开的，SK1 只有接收方用）。用 Horel 等 [HPRV19] 的两步 bootstrap 可以做到不预共享，**但失去 zero-latency**。

---

## 7. Sender-Anamorphic Encryption：不共享密钥也能藏（pp. 22–27）

### 7.1 场景

Alice 被逼用 **Carol 的公钥 fPK**（forced public key）加密指定消息 m0，并交出随机数 R。她希望同时把 m1 送给 **Bob**（duplicate 公钥 dPK），而 Bob 的密钥是**事先完全独立生成的**，两人没有任何共享秘密。

妙处：ct 只有一份，形式上就是 Carol 公钥下的密文；Bob 只是"系统里恰好存在的另一个接收者"。

### 7.2 定义（Def. 3, 4）

- **正确性**：存在 fRandom(fPK, m0, dPK, m1) → R，使得 ct = Enc(fPK, m0; R) 且 Dec(dSK, ct) = m1（除可忽略概率）。
- **安全**：`Real`（R 由 fRandom 生成，且敌手不知道 dPK）与 `Ideal`（只有 fPK，R 真随机）不可区分。敌手每次查询既得 ct 也**得到了 R**——这正是"逼迫交随机数"的建模。

### 7.3 三个充分条件（Sec. 6.1）

1. **common randomness**：任意两把公钥 PK0, PK1，用 PK0 和随机数 R 产生的 ct，也一定是 PK1 在**同一个 R** 下的某个明文的密文。
2. **message recovery from randomness**：给定 (PK, R) 能算出 ct 在 PK 下对应的明文。
3. **equal distribution of plaintexts**：所有公钥共享密文空间；随机 ct 在随机公钥下对应 0 的概率是 1/2。

**Thm 3**：三者齐备 ⇒ Sender-AM（无共享密钥）。fRandom 就是 rejection sampling 的翻版：随机取 R，算 ct = Enc(fPK, m0; R)，看它在 dPK 下解出什么，等于 m1 就输出，否则重抽。正确性由 (1)(2) 保证，不可区分性由 (3) 保证（命中率 1/2，且 dPK 对敌手未知，故 R 看起来就是随机的）。

### 7.4 哪些方案满足（Thm 4）

- **Regev LWE**：密文 (a, b)，a = Σ_{i∈S} a_i，**与公钥无关**（common randomness ✓）；由 a 和公钥可算明文（recovery ✓）；b 在 LWE 下与均匀不可区分，故明文为 0 的概率 ≈ 1/2（equal distribution ✓）。
- **Dual LWE**（GPV08）：密文 (p, c)，p = A^T s + x 与公钥无关；c = u^T s + x + b·q/2，u^T s 与均匀不可区分。同理成立。

### 7.5 为什么别的方案不行（重要的"负结果"）

- **带冗余/解密校验的 CCA 方案**（含 NY 本身）：Bob 能解的密文，对 Carol 几乎一定是无效密文，两条路不可能同时成立。
- **Goldwasser–Micali**：两把公钥模数 N0、N1 独立，没有 common randomness；不知道 N1 的分解就无法判断 ct 在 N1 下是什么明文。这是"似乎不可能"的证据（作者用词谨慎：evidence, seems impossible）。

---

## 8. 结论与"元猜想"（p. 27）

作者自评三点局限：框架没覆盖所有方案；只证明了具备特定性质的方案是 anamorphic；"不具备这些性质"不等于不可能。

结尾的 meta-conjecture：**对任意标准方案，都存在某种技术演示（anamorphism + stego + klepto 的组合）说明独裁者的要求是徒劳的**。最后一句是全文的黑色幽默："独裁者将不得不在我们的研究后面追着跑，这将迫使独裁者保证他的孩子拿到密码学博士学位。"

---

## 9. 精读时值得盯住的几个点（我的批注）

1. **编号错位**：4.2 与 5.3 都写 "according to Definition 4"，但接收方安全定义实际是 **Def. 2**（Def. 4 是 sender 方的）。这是 LNCS 版从扩展版合并时留下的交叉引用错误，读的时候别被绕进去。
2. **Def. 2 的三个条件不对称**：条件 2 是"对每个 m̂，fAME_m̂ 是对称加密方案"——这是**功能性**要求（能正确解密），不是安全性要求。真正的保密性来自 Thm. 1 的推论，定义本身不蕴含。
3. **Thm 1 的敌手没有 dkey，但有 (aPK, aSK)**。如果 dkey 泄露，整个 anamorphic 层立刻崩塌——所以 dkey 的分发是唯一的信任瓶颈，也是 6.4 节 bootstrap 要解决的问题。
4. **zero-latency 与 bandwidth rate 是两个正交指标**：NY 版两者兼得，但牺牲了"无预共享"；bootstrap 版换来无预共享，丢掉 zero-latency。论文自己把这个 trade-off 摆得很清楚。
5. **"带宽率 1"要打个折**：\(|m_1| = |m_0|\) 成立，但 NY 密文本身是普通 CPA 密文的两倍多（两条密文 + 一个 NIZK 证明）。所以"每比特明文携带 1 比特隐藏信息"指的是**相对膨胀后的密文**，不是相对原始密文。
6. **sender 侧的存在性前提**：Alice 必须知道 Bob 的公钥，且系统里必须"有另一个接收者"。这在社会层面是合理的（人权组织的公钥是公开的），但在技术层面意味着 anamorphic 能力不是无条件的。
7. **equal distribution 是计算性的**：LWE 下"概率 1/2"实际是"与均匀不可区分"，rejection sampling 的期望轮数因此也是计算意义上的。

---

## 10. 顺着往下读（后续文献）

- **Anamorphic Encryption, Revisited**（Wang, Chen, Huang, Yung, EUROCRYPT 2024）：指出原始定义不够强（例如缺少对 m1 保密性的显式刻画、独裁者可能有额外检测手段），并给出更强的定义与新的构造。**读完本文建议紧接着读这篇**，正好检验上面第 2、3 点。
- **Anamorphic Resistant Encryption**（CRYPTO 2025）：反向问题——如何设计**抵抗**变形加密的方案。
- **Sender-Anamorphic Encryption Reformulated**、**A Unified Treatment of Anamorphic Encryption**：把 sender 侧的定义与构造系统化。

---

## 附：你在 Zotero 里的 90 处高亮分布

第 1–25 页，全部黄色，最密集的是 p. 9–10（核心思想与"简单方案为何不行"）、p. 24（sender-AM 的 fRandom 定义）。说明你当时的阅读路径是：动机 → 定义 → 构造，跳过了第 5.2 节的 NY 回顾（p. 18–19 无高亮）。复习时优先补这一段，因为 5.3 的构造完全建立在 NY 的两个公钥结构上。

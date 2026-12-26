"""
第 6 步：换一篇论文。《Sender-Anamorphic Encryption Reformulated》(ASIACRYPT 2023) 的构造 II。
对应论文 Fig. 5 + Fig. 6。这里用 23 这个小群做最小版，每一步都能在草稿纸上验算。

先说老论文留下的问题：
    第 2 步里，Alice 和 Bob 事先共享了种子 K。老论文还有一版不共享任何秘密的
    （sender-AM），但它有个毛病：Bob 用自己的私钥去解"任何一条"密文，都会解出
    0 或 1 —— 包括那些根本不是发给他的。他分不出哪些是暗号。新论文管这叫不鲁棒，
    整篇论文就是为了修它。

改法（一句话）：
    把暗号藏进"相邻两条密文的随机数之间"，而不是某一条密文里面。
    单看每一条密文都完全正常；关系对不上，就明确报 ⊥。

故事：
    独裁者逼 Alice 用 Carol 的公钥发 4 条消息（各 1 比特）。
    Alice 想让 Bob 从这 4 条密文里读出 3 个隐藏比特。
    两人之间没有共享秘密，她只知道 Bob 的公钥。

Alice 怎么造随机数（Fig. 6 的 fRandom）：
    r_1 = 随机                          第 1 条不带比特，只是链的起点
    t_i = H( Bob公钥 ^ r_{i-1} )        只需要 Bob 的公钥
    r_i = t_i + b_{i-1}   (mod Q)       把要藏的比特"加"到随机数上
    第 i 条密文 = ElGamal( Carol公钥, 被迫消息; 随机数 r_i )

Bob 怎么读（Fig. 6 的 dDec）：
    他不知道 r_{i-1}，但能从上一条密文里看到 c1 = G ^ r_{i-1}。
    用自己的私钥 x_B 算一下：
        c1 ^ x_B = (G ^ r_{i-1}) ^ x_B = (G ^ x_B) ^ r_{i-1} = Bob公钥 ^ r_{i-1}
    这正是 Alice 用过的那个数。于是他也得到 t_i，再看这一条密文的 c1：
        等于 G ^ t_i        -> 读到 0
        等于 G ^ (t_i + 1)  -> 读到 1
        都不是              -> ⊥（这两条密文之间没有暗号）

填 4 个 TODO，然后：  python anamorphic_chain.py
最后打印 "构造 II OK" 就算过关。
"""

import hashlib
import random

import elgamal as eg

P, G, Q = eg.P, eg.G, eg.Q


def H(x):
    """论文里的 Ĥk：把一个群元素"打乱"成 0 ~ Q-1 之间的一个数。
    真实方案用的是带密钥的哈希函数族；toy 规模下拿 sha256 取模就行。"""
    return int(hashlib.sha256(str(x).encode()).hexdigest(), 16) % Q


def enc(pk, bit, r):
    """和你 elgamal.py 里的 enc 一样，只是随机数 r 由调用者指定（论文写作 Enc(pk, m; r)）。
    返回 (c1, c2)：c1 = G^r，只和随机数有关；c2 是被掩住的比特。"""
    M = pow(G, bit, P)
    return pow(G, r, P), M * pow(pk, r, P) % P


# ============ Alice：造随机数（论文 Fig. 6 的 fRandom） ============
def fRandom(pk_bob, forced, hidden):
    """返回 (R, T) 两个列表，下标都从 0 开始：
        R[i]  第 i+1 条密文用的随机数 r
        T[i]  算它时用到的中间量 t（第 1 条没有，记 None）
    forced = 独裁者逼 Alice 发的比特，hidden = 想让 Bob 读到的比特（比 forced 少 1 个）。
    参数里没有 Carol 的公钥：造随机数只需要 Bob 的公钥。"""
    R, T = [], []
    for i in range(len(forced)):
        if i == 0:
            t = None
            r = random.randrange(1, Q)          # r_1 纯随机，不带比特。它是整条链的起点。
        else:
            t = H(pow(pk_bob, R[-1], P))
            # TODO 1: 算 t = H( Bob公钥 ^ r_上一条 mod P )
            # 提示：上一条的随机数就是 R[-1]；"Bob公钥自己乘 r 次" 写成 pow(pk_bob, R[-1], P)

            # TODO 2: 算 r = (t + 这一条要藏的比特) mod Q
            r = (t + hidden[i - 1]) % Q
            # 提示：第 i+1 条密文藏的是 hidden[i - 1]

        T.append(t)
        R.append(r)
    return R, T


# ============ Bob：读暗号（论文 Fig. 6 的 dDec） ============
def dDec(sk_bob, CT):
    """CT 是 Bob 在信道上看到的一组密文 [ct_1, ct_2, ...]，每个 ct 是 (c1, c2)。
    返回读出的比特列表；只要有相邻两条对不上，就返回 None（论文里的 ⊥）。"""
    bits = []
    for ct_prev, ct in zip(CT, CT[1:]):          # 相邻的两条：前一条、后一条
        c1_prev = ct_prev[0]                     # G ^ r_上一条
        c1 = ct[0]

        # TODO 3: 算 t = H( Bob公钥 ^ r_上一条 )。可 Bob 不知道 r_上一条，这一项他算不了。
        t = H(pow(c1_prev, sk_bob, P))
        #         他手里只有 c1_prev = G ^ r_上一条 和自己的私钥 sk_bob = x_B。
        #         对照文件开头的推导：先算 c1_prev 的 sk_bob 次方，看它等于什么，再丢给 H。

        if c1 == pow(G, t, P):
            bits.append(0)
        elif c1 == pow(G, (t + 1) % Q, P):
            bits.append(1)
        else:
            return None
        # TODO 4: 判断后一条密文藏的是 0、1，还是对不上。
        #         c1 等于 G^t        -> bits.append(0)
        #         c1 等于 G^(t+1)    -> bits.append(1)
        #         都不是             -> return None

    return bits


# ======================= 自测：不要改 =======================
def read(bits):
    return "⊥" if bits is None else bits


def dictator_test(sk, CT):
    """独裁者的猜想："相邻两条密文的随机数之间有条链"。
    他拿手里的一把私钥，照 Bob 的办法去试，数一数有几个环节对得上。"""
    hits = 0
    for (c1_prev, _), (c1, _) in zip(CT, CT[1:]):
        t = H(pow(c1_prev, sk, P))
        hits += c1 in (pow(G, t, P), pow(G, (t + 1) % Q, P))
    return hits


def selftest():
    random.seed(17)               # 固定随机种子：每次运行的数字都一样，方便对照
    pk_carol, sk_carol = eg.keygen()
    pk_bob, sk_bob = eg.keygen()
    pk_dave, sk_dave = eg.keygen()
    print("三个人的钥匙")
    print(f"    Carol  公钥 {pk_carol:>2}  私钥 {sk_carol:>2}     独裁者手里有 Carol 的私钥")
    print(f"    Bob    公钥 {pk_bob:>2}  私钥 {sk_bob:>2}     Alice 只知道这个公钥")
    print(f"    Dave   公钥 {pk_dave:>2}  私钥 {sk_dave:>2}     另一个用户，也看得到这些密文")

    forced = [1, 0, 0, 1]         # 独裁者逼 Alice 发给 Carol 的 4 条消息
    hidden = [1, 0, 1]            # Alice 想让 Bob 读到的 3 个比特          <- 改我试试
    if len(hidden) != len(forced) - 1:
        raise ValueError("hidden 必须比 forced 少 1 个：第 1 条密文不带比特")

    print()
    print("① Alice 造随机数（Fig. 6 的 fRandom）")
    R, T = fRandom(pk_bob, forced, hidden)
    print(f"    第 1 条   r_1 = {R[0]}        纯随机，不带比特")
    for i in range(1, len(R)):
        shared = pow(pk_bob, R[i - 1], P)
        print(f"    第 {i + 1} 条   t = H(Bob公钥 ^ r_{i}) = H({pk_bob} ^ {R[i - 1]} mod {P}) "
              f"= H({shared}) = {T[i]}，加 b_{i} = {hidden[i - 1]}  ->  r_{i + 1} = {R[i]}")

    print()
    print("② 发出去的密文（独裁者看到的全部内容）")
    CT = [enc(pk_carol, m, r) for m, r in zip(forced, R)]
    for i, (m, ct, r) in enumerate(zip(forced, CT, R)):
        got = eg.dec(sk_carol, ct)
        print(f"    ct_{i + 1} = {ct}     c1 = G ^ r_{i + 1} = G ^ {r} = {ct[0]}，"
              f"Carol 解密得到 {got}（{'对' if got == m else '错'}，被迫消息是 {m}）")

    print()
    print("③ Bob 读暗号（Fig. 6 的 dDec）—— 他只有这 4 条密文和自己的私钥")
    for i in range(1, len(CT)):
        c1_prev = CT[i - 1][0]
        print(f"    第 {i + 1} 条   c1_上 ^ x_B = {c1_prev} ^ {sk_bob} mod {P} = {pow(c1_prev, sk_bob, P)}"
              f"     （Alice 当初算的 Bob公钥 ^ r_{i} = {pk_bob} ^ {R[i - 1]} mod {P} "
              f"= {pow(pk_bob, R[i - 1], P)}，是同一个数）")
    got = dDec(sk_bob, CT)
    print(f"    读出 {read(got)}     想藏的是 {hidden}")

    print()
    print("④ 鲁棒性：换个人来读，或者根本没有暗号")
    normal = [enc(pk_carol, m, random.randrange(1, Q)) for m in forced]    # Alice 老老实实发的
    print(f"    Bob                      读这组密文       {read(dDec(sk_bob, CT))}")
    print(f"    Dave                     读同一组密文     {read(dDec(sk_dave, CT))}      钥匙不对")
    print(f"    独裁者（用 Carol 的私钥）  读同一组密文     {read(dDec(sk_carol, CT))}      钥匙不对")
    print(f"    Bob                      读 4 条正常密文  {read(dDec(sk_bob, normal))}      没有夹带")
    print("    （toy 群里每个环节“碰巧对上”的概率是 2/11。偶尔看到不是 ⊥，那就是碰上了；")
    print("      真实群是 2/2^2047，永远碰不上。）")

    print()
    print("⑤ 独裁者的最强一招：猜到“随机数之间有链”，把手里所有私钥都拿去试")
    print(f"    用 Carol 的私钥试   {dictator_test(sk_carol, CT)} / 3 个环节对得上    链不经过 Carol 的钥匙")
    print(f"    用 Dave 的私钥试    {dictator_test(sk_dave, CT)} / 3")
    print(f"    对照：用 Bob 的私钥试  {dictator_test(sk_bob, CT)} / 3            这其实就是 Bob 的 dDec")

    print()
    print("⑥ toy 群的局限 —— 以及 Alice 的随机数为什么绝不能交出去")
    r_back = [next(k for k in range(Q) if pow(G, k, P) == c1) for c1, _ in CT]    # 11 个候选挨个试
    print(f"    独裁者从 c1 = G ^ r 暴力反推出 r = {r_back}    （真实群有 2^2047 个候选，做不到）")
    stolen = [(r_back[i] - H(pow(pk_bob, r_back[i - 1], P))) % Q for i in range(1, len(r_back))]
    print(f"    再用 Bob 的公钥（公开的）重算一遍链，直接读出 {stolen}    不需要任何私钥！")
    print("    所以 Alice 的 r_1 … r_4 一旦交出去，效果和这里一模一样。")

    print()
    if got == hidden:
        print("构造 II OK")
    else:
        print("Bob 没读对：回头检查 4 个 TODO。")

    print()
    print("想一想（组会上可以讲）：")
    print("  1. 第 1 条密文为什么不带比特？")
    print("  2. 把 TODO 1 和 TODO 3 里的 Bob 换成 Carol，⑤ 会变成什么样？独裁者手里正好有 Carol 的私钥。")
    print("  3. 论文说 dDec 要“一组密文一起判定”。如果独裁者每次只准 Alice 发 1 条密文，还报得出 ⊥ 吗？")


if __name__ == "__main__":
    try:
        selftest()
    except NotImplementedError as e:
        print(f"还没做完：{e}")

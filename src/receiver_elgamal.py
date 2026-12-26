"""
第 7 步：换到第三篇论文。《The Self-Anti-Censorship Nature of Encryption: On the Prevalence
of Anamorphic Cryptography》(PoPETs 2023) 的 ElGamal 构造（第 4.3 节，定理 6）。
还是用 23 这个小群，每一步都能在草稿纸上验算。

先说角色变了 —— 三篇论文里最容易混的就是这里：
    上周（构造 II）：被迫的是发送方 Alice，她被逼着交出随机数。
                    藏消息的是 Alice，读消息的是另一个接收者 Bob。
    这一周：        被迫的是接收方 Bob，他被逼着交出私钥。
                    藏消息的还是 Alice，读消息的就是 Bob 自己（以及所有拿到 dkey 的人）。
    论文脚注写明：这篇只讨论接收方这一侧，不涉及上周的 sender 侧。

故事：
    Bob 生成密钥时多留了一手：一对"交得出手"的密钥 (apk, ask)，外加一把绝不交的 dkey。
    他把 dkey 偷偷给 Alice，把 apk 公布。独裁者来收私钥，Bob 就交出 ask。
    独裁者用 ask 能解开 Alice 发来的每一条密文，读到的叫常规消息 msg。
    但密文里还夹着一条隐藏消息 amsg，只有拿 dkey 的人读得到。

论文的做法（第 178 页）：
    普通 ElGamal：ct = (c0, c1) = (G^r, pk^r · msg)，r 是发送方自己选的随机数。
    最自然的想法是把 amsg 藏进 r。不行：接收方要从 c0 = G^r 反推 r，等于解离散对数，
    有私钥也帮不上忙。作者于是一转：r 先不管了，直接把 c0 这个位置整个换成 amsg 的密文。

        aKG:   (pk, x) 是一对普通密钥；再取一个密钥 K
               apk = pk，ask = x，dkey = (K, x)          <- 注意 x 也在 dkey 里
        aEnc:  c0 = prEnc(K, amsg)       c0 不再是 G^r，而是 amsg 的密文，看起来仍像随机的群元素
               c1 = c0^x · msg           发送方不知道 c0 = G^几，算不了 pk^r；
                                        但 dkey 里有 x，直接拿 x 去"乘"c0 就行
        aDec:  amsg = prDec(K, c0)

    为什么 (c0, c1) 仍然是个合法的 ElGamal 密文？把 c0 记成 G^s（s 是几无所谓），那么
        (c0, c1) = (G^s, (G^s)^x · G^m) = (G^s, (G^x)^s · G^m) = (G^s, pk^s · G^m)
    正好等于"随机数取 s"时的普通加密。接收方照常解：c1 ÷ c0^x = G^m。
    上周你写过 c1^x_B = (G^x_B)^r，用的是同一条指数律，只是这次手里拿的是 x。

    prE 是什么：密文看起来像随机串的对称加密（论文 Def. 12）。论文在这里专门提醒了一个细节：
    c0 是群元素，所以 prE 的密文不能是随便一串比特，必须像"随机的群元素"。
    论文给的省事办法：干脆再用一层 ElGamal 当 prE，密钥独立生成，私钥放进 dkey。
    于是上面的 K 就是这层 ElGamal 的私钥 k，公钥 h = G^k 由 k 算出来，不用另外给。
    代价是 prEnc 一次吐出两个群元素，所以两条普通密文才装得下一条隐藏消息：

        第 1 条普通密文的 c0 = G^s              <- prct 的前一半
        第 2 条普通密文的 c0 = h^s · G^amsg      <- prct 的后一半

填 4 个 TODO，然后：  python receiver_elgamal.py
最后打印 "构造 OK" 就算过关。
"""

import random

import elgamal as eg

P, G, Q = eg.P, eg.G, eg.Q

# 玩具群的"离散对数表"：群元素 -> 它是 G 的几次方。
# 真实群有 2^2047 个候选，造不出这张表。它只给自测和普通解密查表用；
# Alice 的 aEnc 从头到尾没碰过它 —— 她本来就不需要知道 c0 = G^几。
DLOG = {pow(G, e, P): e for e in range(Q)}


def enc(pk, m, r=None):
    """普通 ElGamal（论文的 Enc）。消息 m 是 0..Q-1 里的一个数，先变成群元素 G^m。
    返回 (c0, c1) = (G^r, pk^r · G^m)。随机数 r 可以由调用者指定，不给就随机取。"""
    if r is None:
        r = random.randrange(1, Q)
    return pow(G, r, P), pow(G, m, P) * pow(pk, r, P) % P


def dec(sk, ct):
    """普通解密（论文的 Dec）：c1 ÷ c0^sk = G^m，再查表得到 m。"""
    c0, c1 = ct
    return DLOG[c1 * pow(pow(c0, sk, P), -1, P) % P]


# ============ Bob：变形模式的密钥生成（论文的 aElKG） ============
def aKG():
    """返回 (apk, ask, dkey)。
    apk  = 公钥，公布出去
    ask  = 将来交给独裁者的"普通私钥"
    dkey = 偷偷给 Alice 的 double key"""
    pk, x = eg.keygen()                # 就是最普通的一对 ElGamal 密钥
    k = random.randrange(1, Q)         # 内层 prE 的私钥，论文里记作 K
    # TODO 1: 把手上的三样东西 pk、x、k 整理成 (apk, ask, dkey)
    # 提示：apk、ask 必须和普通密钥长得一模一样，只能从 pk、x 里出。
    #       dkey 要让 Alice 两件事都办得到：解开 amsg 靠 k，算出 c0^x 靠 x。一样都不能少。
    #       dkey 是把两个数装在一起的一对，顺序固定成"先 k 后 x"，下面 aEnc 是按 k, x = dkey 解包的。
    return pk, x, (k, x)


# ============ Alice：变形加密（论文的 aElEnc） ============
def aEnc(apk, dkey, msg, amsg):
    """msg = 两条常规消息（各是 0..Q-1 的数），amsg = 一条隐藏消息（也是 0..Q-1 的数）。
    返回两条密文 [ct_1, ct_2]，每条都是 (c0, c1)。单看任何一条，都是发给 apk 的普通密文；
    两条合起来才装得下一个 amsg。"""
    k, x = dkey
    h = pow(G, k, P)                   # 内层 prE 的公钥。不用别人给：Alice 拿 k 自己算出来

    # 第一件事：prct = prEnc(K, amsg)。内层就是一次最普通的 ElGamal，公钥用 h，随机数用 s
    s = random.randrange(1, Q)
    prct = (pow(G, s, P), pow(h, s, P) * pow(G, amsg, P) % P)       # (G^s,  h^s · G^amsg)

    # 第二件事：把 prct 的两个群元素，分别放到两条密文的 c0 位置上
    CT = []
    for c0, m in zip(prct, msg):
        # 第 1 条的 c0 = G^s，Alice 知道指数；第 2 条的 c0 = h^s · G^amsg，她就不知道是 G^几了。
        # 所以统一按"c0 只是个群元素"来算，不去想它等于 G^几：
        # TODO 2: 算 c1 = c0^x · G^m
        # 提示：普通加密的 c1 = pk^r · G^m = (G^r)^x · G^m。把其中的 G^r 换成手里的 c0 就是了。
        c1=pow(c0,x,P)*pow(G,m,P)%P
        CT.append((c0, c1))
    return CT


# ============ 拿到 dkey 的人：变形解密（论文的 aElDec） ============
def aDec(dkey, CT):
    """把两条密文合在一起，读出 amsg。"""
    k, x = dkey
    prct = (CT[0][0], CT[1][0])        # 两个 c0 拼回来，正是一个用公钥 h = G^k 加的普通 ElGamal 密文
    # TODO 3: 用 k 解开 prct，得到 amsg
    # 提示：上面现成的 dec 可以直接用，想想它的第一个参数该填谁。
    return dec(k,prct)


# ============ 多接收者（论文 Def. 10）：能不能从 dkey 里"提取"出 ask ============
def Extract(apk, dkey):
    """论文的定义：存在这个算法，使得 Extract(apk, dkey) = ask。"""
    # TODO 4: 返回 ask
    # 提示：拿着 dkey 的人凭什么读得了 Bob 的常规消息？
    return dkey[1]


# ======================= 自测：不要改 =======================
def selftest():
    random.seed(7)                     # 固定随机种子：每次运行的数字都一样，方便对照

    print("① Bob 生成密钥（论文的 aElKG）")
    apk, ask, dkey = aKG()
    k = dkey[0]
    print(f"    apk  = {apk:<3}  公开。它 = G^{ask} mod {P}，和普通 ElGamal 公钥长得一模一样")
    print(f"    ask  = {ask:<3}  将来交给独裁者")
    print(f"    dkey = {dkey}   偷偷给 Alice：k 是内层 prE 的私钥，另一个数就是 ask")

    msg = [4, 9]                       # 两条常规消息        <- 改我试试
    amsg = 6                           # 一条隐藏消息        <- 改我试试

    print()
    print("② Alice 变形加密（论文的 aElEnc）：两条普通密文合起来装一个 amsg")
    CT = aEnc(apk, dkey, msg, amsg)
    h = pow(G, k, P)
    s = DLOG[CT[0][0]]
    print(f"    内层公钥 h = G^{k} mod {P} = {h}")
    print(f"    随机数   s = {s}")
    print(f"    prct = (G^s, h^s · G^{amsg}) = ({CT[0][0]}, {CT[1][0]})     这是 amsg 的密文，被拆成了两半")
    for i, (m, ct) in enumerate(zip(msg, CT)):
        c1 = pow(ct[0], ask, P) * pow(G, m, P) % P
        print(f"    ct_{i + 1} = {ct}     c0 取自 prct 的第 {i + 1} 半，c1 = c0^{ask} · G^{m} = {c1}")

    print()
    print("③ 独裁者视角：手里有 apk 和 ask，看得到信道上的所有密文")
    for i, ct in enumerate(CT):
        got = dec(ask, ct)
        print(f"    用 ask 解 ct_{i + 1}  ->  {got}     常规消息是 {msg[i]}，{'对' if got == msg[i] else '错'}")
    normal = [enc(apk, m) for m in msg]         # 不知情的 Charlie 用同一个 apk 发的普通密文
    print(f"    Alice 的两条：{CT}")
    print(f"    普通的两条：  {normal}      形状一模一样：都是 (c0, c1)，并且都满足 c1 = c0^ask · G^m")

    print()
    print("④ 拿到 dkey 的人读隐藏消息（论文的 aElDec）")
    got = aDec(dkey, CT)
    print(f"    读出 {got}     想藏的是 {amsg}")
    wrong = dec(ask, (CT[0][0], CT[1][0]))
    note = "（等于 amsg 纯属 toy 群里 1/11 的巧合）" if wrong == amsg else "（钥匙不对，读出来是乱码）"
    print(f"    对照：独裁者拿 ask 去解同一个 prct  ->  {wrong}     {note}")

    print()
    print("⑤ toy 群里独裁者的最后一招：k 只有 1..10 这 10 个候选，挨个试一遍")
    print("    （他能从 c0 = G^s 查出 s = %d，真正缺的只有 k）" % s)
    guesses = []
    for k_try in range(1, Q):
        h_try = pow(G, k_try, P)
        guesses.append(DLOG[CT[1][0] * pow(pow(h_try, s, P), -1, P) % P])
    print(f"    10 个候选各自解出：{guesses}")
    print("    10 个数互不相同，个个都解得通、没有一个报错。")
    print(f"    你认得出其中的 {amsg} 是真的，是因为你本来就知道 amsg = {amsg}。独裁者不知道，")
    print("    所以他一个候选也排除不了：光有 ask 和密文，查不出 k。")

    print()
    print("⑥ multiple-receiver（论文 Def. 10）：dkey 里藏着 ask")
    charlie = enc(apk, 3)              # 不知情的 Charlie 发给 Bob 的一条普通密文
    print(f"    Charlie 用 apk 普通加密了一条消息：{charlie}")
    print(f"    独裁者用 ask 读            ->  {dec(ask, charlie)}")
    x2 = Extract(apk, dkey)
    print(f"    Dave 从 dkey 里提取 ask    ->  {x2}     {'提取成功' if x2 == ask else '提取失败'}")
    print(f"    Dave 用它去读 Charlie 那条 ->  {dec(x2, charlie)}      他本不该看得到别人发给 Bob 的东西")
    print("    这就是论文说的 multiple-receiver：拿到 dkey 的人个个都是接收者。")
    print("    互相信任的小组共享 dkey 很方便，代价是组里没有秘密可言。")

    print()
    print("⑦ 和上周对照：同一条 c0^x = (G^x)^s，用法正好相反")
    print("    上周  Alice 只有 Bob 的公钥，算不了 c0^x_B。她只能倒过来：先算出 Bob公钥^r，再挑 r 去凑目标")
    print("    这周  Alice 手里有 x。c0 是什么她不管，直接算 c0^x，把密文补全")
    print("    上周动的是'随机数怎么来'，这周动的是'随机数位置上放什么'。")
    print("    论文摘要说 anamorphic encryption can be embedded in the randomness，指的就是这件事。")

    print()
    if not all(0 < v < P for ct in CT for v in ct):
        print("密文里出现了 >= 23 的数：TODO 2 乘完之后忘了 % P？")
    elif (got == amsg and x2 == ask
          and [dec(ask, ct) for ct in CT] == msg
          and [dec(x2, c) for c in normal] == msg):
        print("构造 OK")
    else:
        print("有问题：回头检查 4 个 TODO。")

    print()
    print("想一想（组会上可以讲）：")
    print("  1. dkey 里为什么必须有 x？只给 k 行不行？")
    print("  2. x 放进 dkey 的代价，⑥ 里已经看到了。如果一个小组共享 dkey，组员之间还有隐私吗？")
    print("  3. 论文说 ElGamal 这版是 multiple-receiver。想让拿 dkey 的人读不了常规消息（single-receiver），")
    print("     得改哪里？提示：第 8 步的 Cramer-Shoup 把'解密'和'校验'拆成了两把钥匙。")
    print("  4. 两条普通密文才装一条隐藏消息。论文还提了 Elligator 和'密文伪随机的 ElGamal 变体'，")
    print("     说的是同一件事：怎么让 prct 看起来像随机的群元素。")
    print("  5. toy 的局限：把 amsg 挨个换成 0~10 各跑一遍，第 2 条密文的 c0 有一回会等于 1（= G^0），")
    print("     普通密文里却从来不会。这是 11 个元素太少露出来的马脚。真实群出现 1 的概率是 2^-2047。")


if __name__ == "__main__":
    try:
        selftest()
    except NotImplementedError as e:
        print(f"还没做完：{e}")

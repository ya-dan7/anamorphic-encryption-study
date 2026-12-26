"""
第 1 步：实现乘法 ElGamal（加密一个 bit）。

骨架我已经搭好，只有 4 个地方标了 TODO，你把它们填上。
填完运行：  python elgamal.py
没有任何报错、最后打印 "ElGamal 正确性 OK" 就算过关。
"""

import random

# ============ 群参数：固定用这一组，不要改 ============
P = 23   # 模数，是个素数
G = 2    # 生成元
Q = 11   # G 的阶：2^11 mod 23 == 1


def keygen():
    """生成密钥对，返回 (pk, sk)。

    数学：
        sk = x, 从 1..Q-1 里随机取
        pk = G^x mod P
    """
    x = random.randrange(1, Q)      # 得到 1..10
    h = pow(G, x, P)                # 这就是 pk
    return h, x                     # TODO 检查：返回顺序是 (pk, sk)，别接反


def enc(pk, bit):
    """加密一个 bit（0 或 1），返回密文 (c1, c2)。

    数学（bit=0 或 1）：
        M  = G^bit mod P            <- 先把 bit 变成群元素！0->1, 1->2
        y  = 每次重新随机取，1..Q-1
        c1 = G^y mod P
        c2 = M * (pk^y mod P) mod P
    """
    # TODO 1: 把 bit 编码成群元素 M
    # 提示：M = pow(G, bit, P)
    M = pow(G,bit,P)

    # TODO 2: 取随机数 y
    # 提示：和 keygen 里取 x 一模一样
    y = random.randrange(1,Q)

    # TODO 3: 算 c1 和 c2
    # 提示：先算 pk_y = pow(pk, y, P)，再 c2 = M * pk_y % P
    c1 = pow(G,y,P)
    pk_y=pow(pk,y,P)
    c2 = M*pk_y%P

    return c1, c2


def dec(sk, ct):
    """解密，返回 bit。ct 是上面 enc 返回的 (c1, c2)。

    数学：
        s   = c1^sk mod P
        s_inv = s 的模逆
        M   = c2 * s_inv mod P      <- 把密文里的"掩码"除掉
        解码： M == 1 -> 0 ；M == G -> 1
    """
    c1, c2 = ct

    s = pow(c1, sk, P)

    # TODO 4: 求模逆，并还原出 M
    # 提示：s_inv = pow(s, -1, P)   （Python 3.8+ 支持负数指数求模逆）
    #       M = c2 * s_inv % P
    s_inv=pow(s,-1,P)
    M = c2*s_inv%P

    return 0 if M == 1 else 1


# ======================= 自测：不要改 =======================
if __name__ == "__main__":
    pk, sk = keygen()
    print("pk =", pk, " sk =", sk)

    for b in (0, 1):
        for _ in range(10):
            ct = enc(pk, b)
            got = dec(sk, ct)
            if got != b:
                print("错了！期望", b, "得到", got, " 密文 =", ct)
                raise SystemExit(1)

    print("ElGamal 正确性 OK")

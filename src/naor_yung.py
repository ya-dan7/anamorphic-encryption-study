"""
第 3 步：Naor-Yung 变体（论文 5.2 / 5.3 节）。

结构：一把公钥，两把私钥。
    aPK  = (pk0, pk1, sigma)   公开
    aSK  = sk0                 交给独裁者
    dkey = sk1                 自己留着   <- 全部秘密就在这一行

本例故意用一个"朴素的假证明"，让独裁者能抓住我们。
看清它怎么被抓住，你就懂 NIZK 为什么必须存在。

填 3 个 TODO，然后：  python naor_yung.py
"""

import hashlib
import random
import elgamal as eg


# ================= 一个"朴素"的证明（故意有漏洞） =================
# 它想证明："ct0 和 ct1 加密的是同一条消息 m"。
# 做法：直接对 (sigma, ct0, ct1, m) 求哈希。
# 漏洞：证明里偷偷掺进了 m 本身 —— 等于把秘密写在了信封背面。
def prove(sigma, ct0, ct1, m):
    data = sigma + _ct2b(ct0) + _ct2b(ct1) + bytes([m])
    return hashlib.sha256(data).digest()


def verify(sigma, ct0, ct1, pi, m):
    return pi == prove(sigma, ct0, ct1, m)


def _ct2b(ct):
    return ct[0].to_bytes(4, "big") + ct[1].to_bytes(4, "big")


# ============================ 普通 NY（5.2 节） ============================
def KG():
    """返回 (PK, SK)。注意：这里生成两对密钥，但只返回一把私钥。"""
    pk0, sk0 = eg.keygen()
    pk1, sk1 = eg.keygen()        # sk1 生成出来，然后……
    sigma = bytes(random.randrange(256) for _ in range(16))
    # sk1 在这里被丢掉，函数结束就没人知道了。这就是普通用户的正常行为。
    return (pk0, pk1, sigma), sk0


def Enc(PK, m):
    pk0, pk1, sigma = PK
    ct0 = eg.enc(pk0, m)
    ct1 = eg.enc(pk1, m)          # 两个密文加密同一条消息
    pi = prove(sigma, ct0, ct1, m)  # 这时命题是真的，证明也"成立"
    return (ct0, ct1, pi)


def Dec(SK, ct):
    ct0, ct1, pi = ct
    return eg.dec(SK, ct0)


# ============================ 变形 NY（5.3 节） ============================
def aKG():
    """返回 (aPK, aSK, dkey)。和 KG 唯一的区别：sk1 没有被丢掉。"""
    pk0, sk0 = eg.keygen()
    pk1, sk1 = eg.keygen()
    sigma = bytes(random.randrange(256) for _ in range(16))

    aPK = (pk0, pk1, sigma)
    aSK = sk0

    # TODO 1: 把 sk1 留下来当 dkey
    # 提示：dkey = sk1
    dkey = sk1

    return aPK, aSK, dkey


def aEnc(aPK, dkey, m0, m1):
    """一次加密，藏两条消息。返回 (ct0, ct1, pi)。"""
    pk0, pk1, sigma = aPK

    ct0 = eg.enc(pk0, m0)         # 给独裁者看的
    ct1 = eg.enc(pk1, m1)         # 给 Bob 看的

    # TODO 2: 造一个假证明。
    # 提示：命题是"两个密文加密同一条消息"，但这里其实不是。
    #       朴素做法：仍按"同一条消息"去算哈希，只是要挑一个 m 填进去。
    #       为了先看到漏洞，这里就填 m1（骗子露馅的地方），写成：
    #       pi = prove(sigma, ct0, ct1, m1)
    pi = prove(sigma,ct0,ct1,m1)

    return (ct0, ct1, pi)


def aDec(dkey, ct):
    """Bob 用 sk1 解 ct1。"""
    ct0, ct1, pi = ct
    return eg.dec(dkey, ct1)


# ============================ 独裁者的检测器 ============================
def dictator_check(aPK, aSK, ct):
    """独裁者手里有 aPK 和 aSK。返回 'normal' 或 'anamorphic'。

    他能做的唯一一件事：解出 ct0 的明文 m0，然后检查 pi 是否对得上。
    """
    pk0, pk1, sigma = aPK
    ct0, ct1, pi = ct

    m0 = eg.dec(aSK, ct0)

    # TODO 3: 用 m0 验证 pi。对得上 -> "normal"，对不上 -> "anamorphic"
    # 提示：if verify(sigma, ct0, ct1, pi, m0): return "normal"
    #       否则 return "anamorphic"
    if verify(sigma,ct0,ct1,pi,m0):return "normal" 
    else :return "anamorphic"
    pass


# ======================= 自测：不要改 =======================
if __name__ == "__main__":
    N = 100

    # ---- 第一组：普通用户 ----
    PK, SK = KG()
    caught = 0
    for _ in range(N):
        m = random.randrange(2)
        ct = Enc(PK, m)
        if dictator_check(PK, SK, ct) != "normal":
            caught += 1
    print(f"普通模式被误判为变形: {caught}/{N}")

    # ---- 第二组：变形用户 ----
    aPK, aSK, dkey = aKG()
    caught = 0
    for _ in range(N):
        m0 = random.randrange(2)
        m1 = 1 - m0          # 故意让两条消息不同（相同的话本来就区分不出来）
        ct = aEnc(aPK, dkey, m0, m1)

        if eg.dec(aSK, ct[0]) != m0 or aDec(dkey, ct) != m1:
            print("正确性错了！")
            raise SystemExit(1)

        if dictator_check(aPK, aSK, ct) != "normal":
            caught += 1

    print(f"变形模式被识破: {caught}/{N}   <- 独裁者完胜，NIZK 必须存在")

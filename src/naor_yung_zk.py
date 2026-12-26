"""
第 4 步：把第 3 步那个会露馅的假证明，换成真·零知识的证明。

唯一的变化：pi 从 "prove(把 m1 掺进去)" 变成 "simulate(只有陷门才能造)"。
你会看到 100/100 变成 0/100。

填 3 个 TODO，然后：  python naor_yung_zk.py
"""

import random
import elgamal as eg
import nizk


def stmt_of(ct0, ct1):
    """要证明的命题：ct0 和 ct1 加密的是同一条消息。"""
    return ("same-msg", ct0, ct1)


# ============================ 普通 NY（5.2 节） ============================
def KG():
    pk0, sk0 = eg.keygen()
    pk1, sk1 = eg.keygen()
    sigma, aux = nizk.S0_setup()

    # 普通用户：sk1 和 aux 都扔掉（用完就没用了）。
    # 注意这和上一版完全一样，普通用户什么都没变。
    return (pk0, pk1, sigma), sk0


def Enc(PK, m):
    pk0, pk1, sigma = PK
    ct0 = eg.enc(pk0, m)
    ct1 = eg.enc(pk1, m)                    # 同一个 m
    pi = nizk.prove(sigma, stmt_of(ct0, ct1), m)   # 真命题，真证明
    return (ct0, ct1, pi)


def Dec(PK, SK, ct):
    pk0, pk1, sigma = PK
    ct0, ct1, pi = ct
    if not nizk.verify(sigma, stmt_of(ct0, ct1), pi):
        return None
    return eg.dec(SK, ct0)


# ============================ 变形 NY（5.3 节） ============================
def aKG():
    """返回 (aPK, aSK, dkey)。区别只在：该留的都没扔。"""
    pk0, sk0 = eg.keygen()
    pk1, sk1 = eg.keygen()
    sigma, aux = nizk.S0_setup()

    aPK = (pk0, pk1, sigma)
    aSK = sk0

    # TODO 1: dkey 要装两样东西
    #   sk1 —— 用来解 ct1
    #   aux —— 用来伪造证明
    # 提示：dkey = (sk1, aux)
    dkey = (sk1,aux)

    return aPK, aSK, dkey


def aEnc(aPK, dkey, m0, m1):
    pk0, pk1, sigma = aPK
    sk1, aux = dkey

    ct0 = eg.enc(pk0, m0)      # 无辜消息
    ct1 = eg.enc(pk1, m1)      # 秘密消息

    # TODO 2: 造一个"能通过验证、但命题是假的"证明
    # 提示：pi = nizk.simulate(aux, sigma, stmt_of(ct0, ct1))
    pi = nizk.simulate(aux,sigma,stmt_of(ct0,ct1))

    return (ct0, ct1, pi)


def aDec(aPK, dkey, ct):
    pk0, pk1, sigma = aPK
    sk1, aux = dkey
    ct0, ct1, pi = ct

    # TODO 3: 用 sk1 解 ct1
    # 提示：return eg.dec(sk1, ct1)
    return eg.dec(sk1,ct1)


# ============================ 独裁者的检测器 ============================
def dictator_check(aPK, aSK, ct):
    pk0, pk1, sigma = aPK
    ct0, ct1, pi = ct

    m0 = eg.dec(aSK, ct0)                     # 他能解出 m0
    ok = nizk.verify(sigma, stmt_of(ct0, ct1), pi)
    return "normal" if ok else "anamorphic"


# ======================= 自测：不要改 =======================
if __name__ == "__main__":
    N = 100

    # ---- 普通用户 ----
    PK, SK = KG()
    wrong = 0
    for _ in range(N):
        m = random.randrange(2)
        ct = Enc(PK, m)
        assert Dec(PK, SK, ct) == m
        if dictator_check(PK, SK, ct) != "normal":
            wrong += 1
    print(f"普通模式被误判为变形: {wrong}/{N}")

    # ---- 变形用户 ----
    aPK, aSK, dkey = aKG()
    caught = 0
    for _ in range(N):
        m0 = random.randrange(2)
        m1 = 1 - m0
        ct = aEnc(aPK, dkey, m0, m1)

        assert eg.dec(aSK, ct[0]) == m0, "独裁者视角正确性失败"
        assert aDec(aPK, dkey, ct) == m1, "Bob 视角正确性失败"

        if dictator_check(aPK, aSK, ct) != "normal":
            caught += 1
    print(f"变形模式被识破: {caught}/{N}   <- 目标：0/100")

    # ---- 没有陷门的人能伪造吗 ----
    print("\n--- 伪造实验 ---")
    sigma = aPK[2]
    try:
        nizk.simulate(bytes(16), sigma, stmt_of((1, 2), (3, 4)))
        print("居然伪造成功了？（不应该）")
    except ValueError as e:
        print("无陷门伪造证明 ->", e)

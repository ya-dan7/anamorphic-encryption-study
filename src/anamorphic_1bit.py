"""
第 2 步：论文 5.1 节的 "1-bit 变形加密方案"。

原理（拒绝采样）：
    aEnc 反复调用普通 enc 加密 m0，直到 PRF(K, ct) == m1 才停。
    因为 ct 是随机密文，F 输出像掷硬币，平均 2 次就能撞上。

填 4 个 TODO，然后：  python anamorphic_1bit.py
"""

import hashlib
import random
import elgamal as eg


# ============ PRF：输入种子 K 和密文 ct，输出一个 bit ============
def prf(K, ct):
    """把 (K, c1, c2) 哈希一下，取最低 1 位。

    结论上它表现得像"一个只有知道 K 才能预测的随机函数"。
    """
    c1, c2 = ct

    # TODO 1: 拼出要哈希的字节串
    # 提示：整数转字节用 c1.to_bytes(4, "big")（4 字节，大端）
    #       data = K + c1.to_bytes(4, "big") + c2.to_bytes(4, "big")
    data = K+c1.to_bytes(4,"big")+c2.to_bytes(4,"big")

    # TODO 2: 算 sha256，取 1 个 bit
    # 提示：d = hashlib.sha256(data).digest()   # 得到 32 字节
    #       return d[0] & 1                      # 取第一字节的最低位
    d=hashlib.sha256(data).digest()
    return d[0]&1


# ============ aKG：变形密钥生成，产出"一把公钥 + 两把私钥" ============
def aKG():
    """返回 (aPK, aSK, dkey)。

        aPK  = PK             公开的，和普通公钥一模一样
        aSK  = SK             交出去给独裁者的"普通私钥"
        dkey = K              PRF 种子，藏在自己手里
    """
    # 先跑普通 elgamal.keygen() 得到 (PK, SK)，再随机生成 16 字节种子 K
    K = bytes([random.randrange(256) for _ in range(16)])
    aPK, aSK = eg.keygen()
    dkey = K
    return aPK, aSK, dkey


# ============ aEnc：一次加密，藏两条消息 ============
def aEnc(aPK, dkey, m0, m1):
    """返回 (ct, 尝试次数)。

        ct 必须能：
            eg.dec(aSK, ct) == m0     <- 独裁者看到的
            prf(dkey, ct)   == m1     <- Bob 看到的
    """
    tries = 0
    while True:
        tries += 1
        # TODO 4a: 用 aPK 加密 m0，得到新密文 ct
        # 提示：ct = eg.enc(aPK, m0)   <- 每轮都要重新调用，拿到新的随机数 y
        ct = eg.enc(aPK,m0)

        # TODO 4b: 命中条件就返回，否则继续循环
        # 提示：if prf(dkey, ct) == m1: return ct, tries
        if prf(dkey,ct)==m1:return ct,tries
        pass


def aDec(dkey, ct):
    """Bob 用 dkey 解出隐藏消息。"""
    return prf(dkey, ct)


# ======================= 自测：不要改 =======================
if __name__ == "__main__":
    aPK, aSK, dkey = aKG()
    total = 0

    for _ in range(50):
        m0 = random.randrange(2)
        m1 = random.randrange(2)
        ct, tries = aEnc(aPK, dkey, m0, m1)
        total += tries

        seen = eg.dec(aSK, ct)      # 独裁者视角
        hidden = aDec(dkey, ct)     # Bob 视角

        if seen != m0 or hidden != m1:
            print("错了！m0/m1 =", m0, m1, " 独裁者看到", seen, " Bob 看到", hidden)
            raise SystemExit(1)

        if _ < 5:
            print(f"m0={m0}, m1={m1} -> 独裁者解出 {seen}, Bob 解出 {hidden}, 用了 {tries} 次")

    print(f"\nOK 平均尝试次数 = {total/50:.2f}")

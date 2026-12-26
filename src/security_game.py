"""
第 5 步：Definition 2 的安全游戏，量化"区分优势"。

游戏（论文 Def. 2）：
    b = 0 (NormalGame) : (PK, SK)   <- KG      ct <- Enc(PK, m0)
    b = 1 (FullyAGame) : (aPK,aSK)  <- aKG     ct <- aEnc(..., m0, m1)
    两种情况下，独裁者 D 都拿到 (公钥, 私钥) 和密文 ct，然后要猜 b。

优势 = 2 * 准确率 - 1
    0    -> 完全分不清（安全）
    1    -> 百分百看穿（方案废了）

本程序同时测两个方案：
    第 3 步的露馅版  -> 期望优势 ≈ 1   （阳性对照：说明 D 确实能抓）
    第 4 步的 NIZK 版 -> 期望优势 ≈ 0

填 3 个 TODO，然后：  python security_game.py
"""

import random
import elgamal as eg
import naor_yung as ny3
import naor_yung_zk as ny4


# ---------------- 两个方案各自"验证证明"的接口，统一成 check(PK, SK, ct) ----------------
def check_ny3(PK, SK, ct):
    pk0, pk1, sigma = PK
    ct0, ct1, pi = ct
    return ny3.verify(sigma, ct0, ct1, pi, eg.dec(SK, ct0))


def check_ny4(PK, SK, ct):
    pk0, pk1, sigma = PK
    ct0, ct1, pi = ct
    return ny4.nizk.verify(sigma, ny4.stmt_of(ct0, ct1), pi)


SCHEMES = {
    "第3步 露馅版": {
        "KG": ny3.KG, "Enc": ny3.Enc,
        "aKG": ny3.aKG, "aEnc": ny3.aEnc,
        "check": check_ny3,
    },
    "第4步 NIZK版": {
        "KG": ny4.KG, "Enc": ny4.Enc,
        "aKG": ny4.aKG, "aEnc": ny4.aEnc,
        "check": check_ny4,
    },
}


# ============================ 独裁者 D ============================
def D(PK, SK, ct, check):
    """D 手里有：公钥 PK、私钥 SK、密文 ct。猜 "normal" 还是 "anamorphic"。

    他能用的手段，本质上只有这几样，你都可以加进代码里试：
      (a) 用 SK 解出 ct0 的明文，看它是不是对方声称的 m0
      (b) 调用 check，看证明 π 对不对得上
      (c) 统计 ct1 的分布、长度、取值，看有没有异常
      (d) 检查 ct1 到底加密了 0 还是 1（没有 sk1 就做不到，试试看会怎样）

    其中 (b) 是最强的一招，先实现它。
    """
    ct0, ct1, pi = ct

    # TODO 1: 用 SK 解出 ct0 的明文。这一招在两种模式下都"成功"（都是 m0），
    #         所以它单独没法区分，但能帮你确认"这个密文确实在用我的公钥"。
    # 提示：m0 = eg.dec(SK, ct0)
    m0 = eg.dec(SK,ct0)

    # TODO 2: 用 check 验证 π。通过 -> 返回 "normal"；不通过 -> 返回 "anamorphic"
    # 提示：if check(PK, SK, ct): return "normal"
    #       否则 return "anamorphic"
    if check(PK,SK,ct):return "normal"
    else:return "anamorphic"
    return None


# ======================= 游戏：不要改 =======================
def run_game(scheme, N=2000):
    correct = 0
    for _ in range(N):
        b = random.randrange(2)          # 0 = 普通模式, 1 = 变形模式

        if b == 0:
            PK, SK = scheme["KG"]()
            m = random.randrange(2)
            ct = scheme["Enc"](PK, m)
        else:
            aPK, aSK, dkey = scheme["aKG"]()
            m0 = random.randrange(2)
            m1 = 1 - m0
            ct = scheme["aEnc"](aPK, dkey, m0, m1)
            PK, SK = aPK, aSK

        guess = D(PK, SK, ct, scheme["check"])
        if (guess == "anamorphic") == (b == 1):
            correct += 1

    acc = correct / N
    return acc, 2 * acc - 1


if __name__ == "__main__":
    for name, scheme in SCHEMES.items():
        acc, adv = run_game(scheme)
        print(f"{name}: 准确率 {acc:.3f}  区分优势 {adv:+.3f}")

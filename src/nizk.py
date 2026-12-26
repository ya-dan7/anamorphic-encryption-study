"""
第 4 步的零件：一个"理想化"的 NIZK。

============================ 先说清楚 ============================
真实的 NIZK 用数学实现下面三条：
    (1) 完备性：有 witness 的人能造出证明，验证者会通过
    (2) 可靠性：没有 witness 的人造不出能通过的证明
    (3) 零知识：证明本身不泄露 witness 的任何信息

我们这里不写那些数学，而是把这个"三方接口"直接当作一个理想化的
黑盒给出来：证明就是一把由可信黑盒铸出来的随机票，票在表里就算通过。
这样 (1)(3) 天然成立（票是纯随机的，不含任何信息），(2) 由"只有黑盒能
铸票"保证。

代价：你看不到零知识的"数学实现"。收益：你现在就能把 §5.3 的整个方案
跑通，并亲眼看到区分优势从 1 掉到 0。真正的 NIZK 以后单独学。
==================================================================

接口（和论文里的 NIZK 一一对应）：
    S0_setup()            -> (sigma, aux)   sigma 是 CRS，aux 是模拟陷门
    prove(sigma, stmt, w) -> pi             有 witness 的人用
    simulate(aux, sigma, stmt) -> pi        有陷门的人用（能伪造"假命题"的证明）
    verify(sigma, stmt, pi) -> bool         谁都能用
"""

import random

# 黑盒内部状态
_TABLES = {}    # sigma -> {合法证明}
_TRAPS = {}     # sigma -> aux（只有拿到 aux 的人能模拟）


def _rand16():
    return bytes(random.randrange(256) for _ in range(16))


def S0_setup():
    """生成 CRS 和模拟陷门。论文里这个函数叫 S0。"""
    sigma = _rand16()
    aux = _rand16()          # aux 和 sigma 不同，光知道 sigma 猜不到 aux
    _TABLES[sigma] = set()
    _TRAPS[sigma] = aux
    return sigma, aux


def prove(sigma, stmt, witness):
    """证明一个真命题。注意：生成的证明与 witness 无关（这正是"零知识"）。"""
    pi = _rand16()
    _TABLES[sigma].add(pi)
    return pi


def simulate(aux, sigma, stmt):
    """凭陷门，为任意命题（哪怕它是假的）造一个可验证的证明。"""
    if _TRAPS.get(sigma) != aux:
        raise ValueError("没有模拟陷门，伪造不了证明")
    pi = _rand16()
    _TABLES[sigma].add(pi)
    return pi


def verify(sigma, stmt, pi):
    return pi in _TABLES.get(sigma, set())

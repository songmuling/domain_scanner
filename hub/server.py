#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Domain Hub - 统一域名扫描集群 Master 控制中心 (Nezha 架构)
- 支持 Agent 自动发现与注册
- 支持 Token 安全握手鉴权
- 支持 Web 端多节点一键切片分发、启动、暂停、停止
- 支持实时多机进度条监控、扫速聚合、可用域名库与生命周期管理
- 纯 Python 3 标准库打造，零外部依赖
"""

import os
import sys
import ssl
import time
import re
import json
import socket
import sqlite3
import secrets
import urllib.request
import urllib.error
import urllib.parse
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from datetime import datetime, timezone, timedelta
import threading
import concurrent.futures

try:
    from mem_index import MemDomainIndex, HAS_NUMPY, build_bloom_from_domains, build_shard_bitmap_bytes, slug_to_domain_index
except ImportError:
    MemDomainIndex = None
    HAS_NUMPY = False
    build_bloom_from_domains = None
    build_shard_bitmap_bytes = None
    slug_to_domain_index = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
STATIC_DIR = os.path.join(BASE_DIR, "static")
DB_PATH = os.path.join(DATA_DIR, "domains.db")

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(STATIC_DIR, exist_ok=True)

DB_LOCK = threading.Lock()
WORK_STEAL_LOCK = threading.Lock()

# 全局忽略部分特殊网络环境下的 SSL 证书校验错误
ssl_context = ssl.create_default_context()
ssl_context.check_hostname = False
ssl_context.verify_mode = ssl.CERT_NONE

# ICANN / IETF / IGO 官方政策永久法定保留字 (权威全量 ICANN Specification 5 规范库)
_SERVER_RESERVED_JSON_PATH = os.path.join(DATA_DIR, "icann_reserved.json")
ICANN_RESERVED_PREFIXES = {
    "gnso", "iesg", "imso", "example", "nic", "whois", "w3c", "iana", "icann", "internic", "rfc-editor",
    "wto", "spr", "nato", "unesco", "unicef", "unhcr", "undp", "unep", "opec", "interpol", "iaea", "imf",
    "bceao", "uemoa", "bstdp", "icglr", "puasp", "aripo", "cern", "asean", "ecb", "eib", "bis", "ioc"
}
for _p in [_SERVER_RESERVED_JSON_PATH, os.path.join(BASE_DIR, "icann_reserved.json"), os.path.join(os.path.dirname(BASE_DIR), "agent", "icann_reserved.json")]:
    if os.path.exists(_p):
        try:
            with open(_p, "r", encoding="utf-8") as _f:
                ICANN_RESERVED_PREFIXES.update(json.load(_f))
            break
        except Exception as _e:
            pass

def calc_domain_total(length, use_letters=True, use_digits=False, use_hyphen=False):
    """O(1) 计算任意规则下的候选域名空间全量 (带连字符时总长严格等于 length 位)"""
    chars = ""
    if use_letters:
        chars += "abcdefghijklmnopqrstuvwxyz"
    if use_digits:
        chars += "0123456789"
    if not chars:
        return 0
    pool_len = len(chars)
    if use_hyphen:
        if length < 3:
            return 0
        char_len = length - 1
        pos_count = length - 2
        return (pool_len ** char_len) * pos_count
    else:
        return pool_len ** length

VOWELS_LIST = list("aeiou")
CONSONANTS_LIST = list("bcdfghjklmnpqrstvwxyz")
LETTERS_LIST = list("abcdefghijklmnopqrstuvwxyz")
DIGITS_LIST = list("0123456789")
ALPHANUM_LIST = LETTERS_LIST + DIGITS_LIST

VOWELS_SET = set(VOWELS_LIST)
CONSONANTS_SET = set(CONSONANTS_LIST)
LETTERS_SET = set(LETTERS_LIST)
DIGITS_SET = set(DIGITS_LIST)
ALPHANUM_SET = set(ALPHANUM_LIST)

def parse_template(pattern_str):
    """
    将用户模板字符串解析为 slots 列表与笛卡尔积总数
    支持：
    1. 占位符: L/?l(字母26), D/?d(数字10), V/?v(元音5), C/?c(辅音21), */?*(任意36)
    2. 方括号集: [abc], [a-z], [0-9]
    3. 重复量词: L{2}, D{3}, [a-z]{2}
    4. 分支选择: (88|66|99|vip)
    5. 固定字面量: 888, vip, ai, - 等
    """
    s = pattern_str.strip()
    if not s:
        raise ValueError("模板表达式不能为空")

    slots = []
    i = 0
    n = len(s)

    while i < n:
        if s[i] == '(':
            end = s.find(')', i)
            if end == -1:
                raise ValueError("括号未闭合: 缺少 ')'")
            options = [opt.strip().lower() for opt in s[i+1:end].split('|') if opt.strip()]
            if not options:
                raise ValueError("括号内选项不能为空")
            next_idx = end + 1
            repeat = 1
            if next_idx < n and s[next_idx] == '{':
                rep_end = s.find('}', next_idx)
                if rep_end != -1 and s[next_idx+1:rep_end].isdigit():
                    repeat = int(s[next_idx+1:rep_end])
                    next_idx = rep_end + 1
            for _ in range(repeat):
                slots.append(options)
            i = next_idx
            continue

        if s[i] == '[':
            end = s.find(']', i)
            if end == -1:
                raise ValueError("方括号未闭合: 缺少 ']'")
            inside = s[i+1:end].lower()
            chars = set()
            j = 0
            while j < len(inside):
                if j + 2 < len(inside) and inside[j+1] == '-':
                    c_start = inside[j]
                    c_end = inside[j+2]
                    for code in range(ord(c_start), ord(c_end) + 1):
                        chars.add(chr(code))
                    j += 3
                else:
                    chars.add(inside[j])
                    j += 1
            sorted_chars = sorted(list(chars))
            if not sorted_chars:
                raise ValueError("方括号字符集解析为空")
            next_idx = end + 1
            repeat = 1
            if next_idx < n and s[next_idx] == '{':
                rep_end = s.find('}', next_idx)
                if rep_end != -1 and s[next_idx+1:rep_end].isdigit():
                    repeat = int(s[next_idx+1:rep_end])
                    next_idx = rep_end + 1
            for _ in range(repeat):
                slots.append(sorted_chars)
            i = next_idx
            continue

        if s[i] == '?':
            if i + 1 >= n:
                raise ValueError("问号后缺少占位符类型 (如 ?l, ?d, ?v, ?c, ?*)")
            t = s[i+1].lower()
            if t in ('l', 'a'): pool = LETTERS_LIST
            elif t == 'd': pool = DIGITS_LIST
            elif t == 'v': pool = VOWELS_LIST
            elif t == 'c': pool = CONSONANTS_LIST
            elif t == '*': pool = ALPHANUM_LIST
            else: raise ValueError(f"未知的通配占位符: ?{t}")
            next_idx = i + 2
            repeat = 1
            if next_idx < n and s[next_idx] == '{':
                rep_end = s.find('}', next_idx)
                if rep_end != -1 and s[next_idx+1:rep_end].isdigit():
                    repeat = int(s[next_idx+1:rep_end])
                    next_idx = rep_end + 1
            for _ in range(repeat):
                slots.append(pool)
            i = next_idx
            continue

        ch = s[i]
        next_idx = i + 1
        repeat = 1
        if next_idx < n and s[next_idx] == '{':
            rep_end = s.find('}', next_idx)
            if rep_end != -1 and s[next_idx+1:rep_end].isdigit():
                repeat = int(s[next_idx+1:rep_end])
                next_idx = rep_end + 1

        if ch == 'L':
            for _ in range(repeat): slots.append(LETTERS_LIST)
            i = next_idx
        elif ch == 'D':
            for _ in range(repeat): slots.append(DIGITS_LIST)
            i = next_idx
        elif ch == 'V':
            for _ in range(repeat): slots.append(VOWELS_LIST)
            i = next_idx
        elif ch == 'C':
            for _ in range(repeat): slots.append(CONSONANTS_LIST)
            i = next_idx
        elif ch == '*':
            for _ in range(repeat): slots.append(ALPHANUM_LIST)
            i = next_idx
        else:
            lit = [ch.lower()]
            k = i + 1
            while k < n and s[k] not in ('(', '[', '?', 'L', 'D', 'V', 'C', '*'):
                lit.append(s[k].lower())
                k += 1
            lit_str = "".join(lit)
            slots.append([lit_str])
            i = k

    total = 1
    for slot in slots:
        total *= len(slot)
    return slots, total

def generate_template_domain(index, slots, suffix="com"):
    res = []
    curr = index
    for choices in reversed(slots):
        m = len(choices)
        res.append(choices[curr % m])
        curr //= m
    res.reverse()
    name = "".join(res)
    return f"{name}.{suffix}"

def ensure_assignment_bounds(conn, row, task_row):
    """确保分片记录具备精准的 start_idx 和 end_idx 区间，无缝兼容历史运行中的旧任务"""
    if row["start_idx"] is not None and row["end_idx"] is not None:
        return row["start_idx"], row["end_idx"], row["total"]

    length = task_row["length"] if "length" in task_row.keys() and task_row["length"] is not None else 4
    use_letters = bool(task_row["use_letters"]) if "use_letters" in task_row.keys() and task_row["use_letters"] is not None else True
    use_digits = bool(task_row["use_digits"]) if "use_digits" in task_row.keys() and task_row["use_digits"] is not None else False
    use_hyphen = bool(task_row["use_hyphen"]) if "use_hyphen" in task_row.keys() and task_row["use_hyphen"] is not None else False

    total_all = calc_domain_total(length, use_letters, use_digits, use_hyphen)
    s_num = row["shard_num"]
    s_tot = row["shard_total"]
    if s_tot <= 0:
        s_tot = 1
    s_idx = ((s_num - 1) * total_all) // s_tot
    e_idx = (s_num * total_all) // s_tot
    tot = e_idx - s_idx

    conn.execute("""
    UPDATE task_assignments SET start_idx = ?, end_idx = ?, total = ?
    WHERE id = ?;
    """, (s_idx, e_idx, tot, row["id"]))
    conn.commit()
    return s_idx, e_idx, tot

def get_beijing_time_str():
    bj_tz = timezone(timedelta(hours=8))
    return datetime.now(bj_tz).strftime("%Y-%m-%d %H:%M:%S")

def clean_domain_name(s):
    if not s:
        return ""
    return s.split(".")[0].replace("-", "").lower()

def derive_domain_mode(domain):
    """
    严格按照域名主体(slug)总长度(包含连字符)推导标准模式:
    - a-b.com  -> 前缀 'a-b' 长度为 3，纯字母+连字符 -> 3letter-
    - ac-w.com -> 前缀 'ac-w' 长度为 4，纯字母+连字符 -> 4letter-
    - 1-46.com -> 前缀 '1-46' 长度为 4，纯数字+连字符 -> 4num-
    - aa-1.com -> 前缀 'aa-1' 长度为 4，字母+数字+连字符 -> 4mix-
    - 1234.com -> 前缀 '1234' 长度为 4，纯数字 -> 4num
    """
    if not domain:
        return "4letter"
    slug = domain.split(".")[0].lower()
    has_hyphen = "-" in slug
    chars_only = slug.replace("-", "")
    L = len(slug)
    if chars_only.isdigit():
        c_type = "num"
    elif chars_only.isalpha():
        c_type = "letter"
    else:
        c_type = "mix"
    return f"{L}{c_type}{'-' if has_hyphen else ''}"

VOWELS_SET = set("aeiou")
RARE_CONSONANTS_SET = set("qxzvy")

def analyze_domain_features(domain):
    clean_name = clean_domain_name(domain)
    if not clean_name:
        return {
            "max_repeat": 1, "max_seq": 1, "max_seq_asc": 1, "max_seq_desc": 1,
            "is_palindrome": 0, "patterns": "", "is_pronounceable": 0,
            "has_vowel": 0, "is_clean": 1
        }

    # 1. 最高连字 / 叠字 / 豹子
    max_rep = 1
    cur_rep = 1
    for i in range(1, len(clean_name)):
        if clean_name[i] == clean_name[i - 1]:
            cur_rep += 1
            if cur_rep > max_rep:
                max_rep = cur_rep
        else:
            cur_rep = 1

    # 2. 最高顺子 / 连号 (区分正序与倒序)
    max_asc = 1
    cur_asc = 1
    max_desc = 1
    cur_desc = 1
    for i in range(1, len(clean_name)):
        c1, c2 = clean_name[i - 1], clean_name[i]
        diff = ord(c2) - ord(c1)
        same_type = (c1.isalpha() and c2.isalpha()) or (c1.isdigit() and c2.isdigit())
        if same_type and diff == 1:
            cur_asc += 1
            if cur_asc > max_asc:
                max_asc = cur_asc
        else:
            cur_asc = 1

        if same_type and diff == -1:
            cur_desc += 1
            if cur_desc > max_desc:
                max_desc = cur_desc
        else:
            cur_desc = 1
    max_seq = max(max_asc, max_desc)

    # 3. 对称回文 (3字及以上)
    is_palindrome = 1 if (len(clean_name) >= 3 and clean_name == clean_name[::-1]) else 0

    # 4. 特殊形态结构全谱系 (方案 A: 严格区分 4位/5位/6位 形态家族，杜绝中间滑动乱码)
    matched_pats = []
    L = len(clean_name)
    if L == 4:
        c1, c2, c3, c4 = clean_name[0], clean_name[1], clean_name[2], clean_name[3]
        if c1 == c2 and c3 == c4 and c1 != c3:
            matched_pats.extend(["aabb", "pairs"])
        if c1 == c3 and c2 == c4 and c1 != c2:
            matched_pats.extend(["abab", "alternating"])
        if c1 == c4 and c2 == c3 and c1 != c2:
            matched_pats.append("abba")
        if (c1 == c2 == c3 and c1 != c4) or (c2 == c3 == c4 and c1 != c2):
            matched_pats.extend(["aaab", "baaa", "one_diff"])
    elif L == 5:
        c1, c2, c3, c4, c5 = clean_name[0], clean_name[1], clean_name[2], clean_name[3], clean_name[4]
        # 5位专属顶级形态：葫芦双三连 (AAABB / AABBB)
        if (c1 == c2 == c3 and c4 == c5 and c1 != c4) or (c1 == c2 and c3 == c4 == c5 and c1 != c3):
            matched_pats.extend(["aaabb", "aabbb", "pairs"])
        if c1 == c2 and c4 == c5 and c1 != c3:
            matched_pats.append("aabaa")
        # 5位专属交替 (ABABA)
        if c1 == c3 == c5 and c2 == c4 and c1 != c2:
            matched_pats.extend(["ababa", "alternating"])
        # 5位首尾贴边 4 位对子 (AABB+x 或 x+AABB) - 仅作为子形态标记，不混淆AAABB葫芦
        w_head, w_tail = clean_name[:4], clean_name[1:]
        if (w_head[0] == w_head[1] and w_head[2] == w_head[3] and w_head[0] != w_head[2]) or \
           (w_tail[0] == w_tail[1] and w_tail[2] == w_tail[3] and w_tail[0] != w_tail[2]):
            matched_pats.append("aabb")
        if (w_head[0] == w_head[2] and w_head[1] == w_head[3] and w_head[0] != w_head[1]) or \
           (w_tail[0] == w_tail[2] and w_tail[1] == w_tail[3] and w_tail[0] != w_tail[1]):
            matched_pats.append("abab")
        # 4带1 (AAAAB / BAAAA)
        if (c1 == c2 == c3 == c4 and c1 != c5) or (c2 == c3 == c4 == c5 and c1 != c2):
            matched_pats.extend(["aaaab", "baaaa", "one_diff"])
    elif L == 6:
        c1, c2, c3, c4, c5, c6 = clean_name[0], clean_name[1], clean_name[2], clean_name[3], clean_name[4], clean_name[5]
        # 6位专属顶级形态
        # 1. AAABBB (三连双豹)
        if c1 == c2 == c3 and c4 == c5 == c6 and c1 != c4:
            matched_pats.extend(["aaabbb", "pairs"])
        # 2. AABBCC (三连对 / 步步高)
        if c1 == c2 and c3 == c4 and c5 == c6 and len({c1, c3, c5}) == 3:
            matched_pats.extend(["aabbcc", "pairs"])
        # 3. ABABAB (三周期交替)
        if c1 == c3 == c5 and c2 == c4 and c1 != c2:
            matched_pats.extend(["ababab", "alternating"])
        # 4. ABCABC (重叠双胞胎)
        if c1 == c4 and c2 == c5 and c3 == c6 and len({c1, c2, c3}) >= 2 and (c1 != c2 or c2 != c3):
            matched_pats.extend(["abcabc", "twins"])
        # 6位首尾贴边 4 位对子 (AABB+xx 或 xx+AABB) - 仅作为子形态标记，不混淆AAABBB/AABBCC双豹
        w_head, w_tail = clean_name[:4], clean_name[2:]
        if (w_head[0] == w_head[1] and w_head[2] == w_head[3] and w_head[0] != w_head[2]) or \
           (w_tail[0] == w_tail[1] and w_tail[2] == w_tail[3] and w_tail[0] != w_tail[2]):
            matched_pats.append("aabb")
        if (w_head[0] == w_head[2] and w_head[1] == w_head[3] and w_head[0] != w_head[1]) or \
           (w_tail[0] == w_tail[2] and w_tail[1] == w_tail[3] and w_tail[0] != w_tail[1]):
            matched_pats.append("abab")
        # 5带1 (AAAAAB / BAAAAA)
        if (c1 == c2 == c3 == c4 == c5 and c1 != c6) or (c2 == c3 == c4 == c5 == c6 and c1 != c2):
            matched_pats.extend(["aaaaab", "baaaaa", "one_diff"])
    elif L > 6:
        # 更长位数首尾贴边对子
        w_head, w_tail = clean_name[:4], clean_name[-4:]
        if (w_head[0] == w_head[1] and w_head[2] == w_head[3] and w_head[0] != w_head[2]) or \
           (w_tail[0] == w_tail[1] and w_tail[2] == w_tail[3] and w_tail[0] != w_tail[2]):
            matched_pats.append("aabb")
        if (w_head[0] == w_head[2] and w_head[1] == w_head[3] and w_head[0] != w_head[1]) or \
           (w_tail[0] == w_tail[2] and w_tail[1] == w_tail[3] and w_tail[0] != w_tail[1]):
            matched_pats.append("abab")
    patterns_str = ",".join(list(set(matched_pats)))

    # 5. 自然发音 / 易读双拼 (元辅交替，不连续出现>=3辅音或>=3元音)
    is_pron = 0
    if clean_name.isalpha() and len(clean_name) >= 3:
        is_pron = 1
        c_count = 0
        for ch in clean_name:
            if ch in VOWELS_SET:
                c_count = 0
            else:
                c_count += 1
                if c_count >= 3:
                    is_pron = 0
                    break
        if is_pron:
            v_count = 0
            for ch in clean_name:
                if ch in VOWELS_SET:
                    v_count += 1
                    if v_count >= 3:
                        is_pron = 0
                        break
                else:
                    v_count = 0
            if is_pron and not any(ch in VOWELS_SET for ch in clean_name):
                is_pron = 0

    # 6. 包含元音
    has_vowel = 1 if any(ch in VOWELS_SET for ch in clean_name) else 0

    # 7. 避冷门 (无生僻辅音 q, x, z, v, y)
    is_clean = 1 if not any(ch in RARE_CONSONANTS_SET for ch in clean_name) else 0

    return {
        "max_repeat": max_rep,
        "max_seq": max_seq,
        "max_seq_asc": max_asc,
        "max_seq_desc": max_desc,
        "is_palindrome": is_palindrome,
        "patterns": patterns_str,
        "is_pronounceable": is_pron,
        "has_vowel": has_vowel,
        "is_clean": is_clean
    }

def has_consecutive_same(s, n):
    name = clean_domain_name(s)
    if not name or not n:
        return 0
    try:
        n = int(n)
    except Exception:
        return 0
    if n < 2 or len(name) < n:
        return 0
    pattern = r"([a-z0-9])\1{" + str(n - 1) + ",}"
    return 1 if re.search(pattern, name) else 0

def has_sequential(s, n, direction="any"):
    name = clean_domain_name(s)
    if not name or not n:
        return 0
    try:
        n = int(n)
    except Exception:
        return 0
    if n < 2 or len(name) < n:
        return 0

    check_asc = direction in ("asc", "any")
    check_desc = direction in ("desc", "any")

    for i in range(len(name) - n + 1):
        sub = name[i:i + n]
        if check_asc and (sub.isalpha() or sub.isdigit()) and all(ord(sub[j]) + 1 == ord(sub[j + 1]) for j in range(n - 1)):
            return 1
        if check_desc and (sub.isalpha() or sub.isdigit()) and all(ord(sub[j]) - 1 == ord(sub[j + 1]) for j in range(n - 1)):
            return 1
    return 0

def match_pattern(s, pat):
    name = clean_domain_name(s)
    if not name or not pat:
        return 0
    pat = pat.lower()
    if pat == "palindrome":
        return 1 if len(name) >= 3 and name == name[::-1] else 0

    plen = len(pat)
    if len(name) < plen:
        return 0

    for i in range(len(name) - plen + 1):
        window = name[i:i + plen]
        m_pat2win = {}
        m_win2pat = {}
        matched = True
        for p_ch, w_ch in zip(pat, window):
            if p_ch in m_pat2win:
                if m_pat2win[p_ch] != w_ch:
                    matched = False
                    break
            elif w_ch in m_win2pat:
                matched = False
                break
            else:
                m_pat2win[p_ch] = w_ch
                m_win2pat[w_ch] = p_ch
        if matched:
            return 1
    return 0


def is_pronounceable(s):
    name = clean_domain_name(s)
    if not name.isalpha() or len(name) < 3:
        return 0
    c_count = 0
    for ch in name:
        if ch in VOWELS_SET:
            c_count = 0
        else:
            c_count += 1
            if c_count >= 3:
                return 0
    v_count = 0
    for ch in name:
        if ch in VOWELS_SET:
            v_count += 1
            if v_count >= 3:
                return 0
        else:
            v_count = 0
    return 1 if any(ch in VOWELS_SET for ch in name) else 0

REGEXP_CACHE = {}

def sqlite_regexp(pattern, text):
    if not text or not pattern:
        return 0
    try:
        compiled = REGEXP_CACHE.get(pattern)
        if compiled is None:
            if len(REGEXP_CACHE) > 500:
                REGEXP_CACHE.clear()
            compiled = re.compile(pattern, re.IGNORECASE)
            REGEXP_CACHE[pattern] = compiled
        return 1 if compiled.search(text) else 0
    except Exception:
        return 0

def build_exclude_glob_pattern(exclude_chars: str):
    """
    将用户输入的排除字符 (如 '4', '4,7', '47', '0,4', 'o,l', '4,-')
    转换为高效且安全的 SQLite GLOB 排除规则 (如 '*[4]*', '*[47]*', '*[-4]*')
    自动过滤非字符符号，并进行字母大小写补全以确保大小写不敏感匹配。
    """
    if not exclude_chars:
        return None
    s = str(exclude_chars)
    for d in (',', '，', '、', ' ', '|', '/', ';', '；', '\t', '\n'):
        s = s.replace(d, '')
    chars = []
    seen = set()
    has_hyphen = False
    for ch in s:
        cl = ch.lower()
        if cl == '-':
            has_hyphen = True
        elif cl.isalnum() and cl not in seen:
            seen.add(cl)
            chars.append(cl)
            if cl.isalpha():
                chars.append(cl.upper())
    if not chars and not has_hyphen:
        return None
    inner = ("-" if has_hyphen else "") + "".join(chars)
    return f"*[{inner}]*"

def is_template_pattern(s):
    """
    判断用户输入是否应作为定向模板/掩码解析:
    1. 包裹双引号如 "cold" -> 明确指定为字面量，非模板
    2. 包含结构符号: [], {}, (), |, *, ? -> 100% 模板
    3. 包含大写占位符: L, D, V, C -> 模板 (大写 DDDDDD, LL888, DDDvip)
    4. 纯小写且不含结构符 (如 vip, 888, cold) -> 普通字面量搜索
    """
    if not s:
        return False
    s_trimmed = s.strip()
    if (s_trimmed.startswith('"') and s_trimmed.endswith('"')) or (s_trimmed.startswith("'") and s_trimmed.endswith("'")):
        return False
    # 结构字符
    if any(ch in s_trimmed for ch in ['[', ']', '{', '}', '(', ')', '|', '*', '?']):
        return True
    # 大写占位符
    if any(ch in s_trimmed for ch in ['L', 'D', 'V', 'C']):
        return True
    return False

def compile_template_for_search(pattern_str):
    """
    将用户定向模板表达式编译为供 SQLite 毫秒级搜索的数据结构:
    - regex: 精确校验正则
    - candidate_modes: 可直接下推 B-Tree 索引的候选 mode 列表 (如 ['6num'])
    - fts_literals: 可下推 FTS5 全文索引的固定字面量子串 (如 ['888'])
    """
    s = pattern_str.strip()
    suffix_target = ""
    if "." in s:
        parts = s.rsplit(".", 1)
        s = parts[0]
        suffix_target = parts[1].lower() if parts[1] else "com"

    slots, total_all = parse_template(s)
    
    min_len = 0
    max_len = 0
    has_letters = False
    has_digits = False
    has_hyphen = False
    only_letters = True
    only_digits = True

    regex_parts = []
    fts_literals = []
    glob_parts = []
    glob_possible = True

    for slot in slots:
        opt_lens = [len(opt) for opt in slot]
        min_len += min(opt_lens)
        max_len += max(opt_lens)
        
        all_chars = set("".join(slot))
        if any(ch in LETTERS_SET for ch in all_chars):
            has_letters = True
        if any(ch in DIGITS_SET for ch in all_chars):
            has_digits = True
        if '-' in all_chars:
            has_hyphen = True
        if not all_chars.issubset(LETTERS_SET):
            only_letters = False
        if not all_chars.issubset(DIGITS_SET):
            only_digits = False
            
        if len(slot) == 1 and len(slot[0]) >= 2:
            fts_literals.append(slot[0].lower())
            
        if len(slot) == 1:
            val = slot[0]
            regex_parts.append(re.escape(val))
            if glob_possible and not any(c in val for c in "*?[]"):
                glob_parts.append(val.lower())
            else:
                glob_possible = False
        else:
            s_set = set(slot)
            if s_set == LETTERS_SET:
                regex_parts.append("[a-z]")
                glob_parts.append("[a-z]")
            elif s_set == DIGITS_SET:
                regex_parts.append("[0-9]")
                glob_parts.append("[0-9]")
            elif s_set == VOWELS_SET:
                regex_parts.append("[aeiou]")
                glob_parts.append("[aeiou]")
            elif s_set == CONSONANTS_SET:
                regex_parts.append("[bcdfghjklmnpqrstvwxyz]")
                glob_parts.append("[bcdfghjklmnpqrstvwxyz]")
            elif s_set == ALPHANUM_SET:
                regex_parts.append("[a-z0-9]")
                glob_parts.append("[0-9a-z]")
            elif all(len(x) == 1 for x in slot):
                regex_parts.append("[" + re.escape("".join(sorted(slot))) + "]")
                if glob_possible and all(x.isalnum() for x in slot):
                    glob_parts.append("[" + "".join(sorted(slot)) + "]")
                else:
                    glob_possible = False
            else:
                regex_parts.append("(?:" + "|".join(re.escape(x) for x in slot) + ")")
                glob_possible = False

    regex_body = "".join(regex_parts)
    if suffix_target:
        regex_full = f"^{regex_body}\\.{re.escape(suffix_target)}$"
    else:
        regex_full = f"^{regex_body}\\.[a-z0-9\\-]+$"

    glob_full = None
    if glob_possible and glob_parts:
        glob_body = "".join(glob_parts)
        glob_full = f"{glob_body}.{suffix_target}" if suffix_target else f"{glob_body}.*"

    candidate_modes = []
    if min_len == max_len and min_len in (3, 4, 5, 6):
        l = min_len
        # 1. 检查是否存在一种赋值路径使得整个域名为纯字母 (无数字、无连字符)
        can_be_pure_letters = all(
            any(all(ch in LETTERS_SET for ch in opt) for opt in slot)
            for slot in slots
        )
        # 2. 检查是否存在一种赋值路径使得整个域名为纯数字 (无字母、无连字符)
        can_be_pure_digits = all(
            any(all(ch in DIGITS_SET for ch in opt) for opt in slot)
            for slot in slots
        )
        # 3. 检查是否存在赋值路径使得整个域名同时包含字母与数字 (混合模式)
        slot_can_letter = any(any(any(ch in LETTERS_SET for ch in opt) for opt in slot) for slot in slots)
        slot_can_digit = any(any(any(ch in DIGITS_SET for ch in opt) for opt in slot) for slot in slots)
        can_be_mix = slot_can_letter and slot_can_digit and not (only_letters or only_digits)

        # 4. 连字符检查
        must_have_hyphen = all(all('-' in opt for opt in slot) for slot in slots)
        can_have_hyphen = any(any('-' in opt for opt in slot) for slot in slots)

        if can_be_pure_digits and not must_have_hyphen:
            candidate_modes.append(f"{l}num")
        if can_be_pure_letters and not must_have_hyphen:
            candidate_modes.append(f"{l}letter")
        if can_be_mix and not must_have_hyphen:
            candidate_modes.append(f"{l}mix")

        if can_have_hyphen:
            if can_be_pure_digits:
                candidate_modes.append(f"{l}num-")
            if can_be_pure_letters:
                candidate_modes.append(f"{l}letter-")
            if can_be_mix:
                candidate_modes.append(f"{l}mix-")

    return {
        "regex": regex_full,
        "glob": glob_full,
        "candidate_modes": candidate_modes,
        "fts_literals": fts_literals,
        "min_len": min_len,
        "max_len": max_len,
        "total": total_all
    }

def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA cache_size = -65536;")      # 64MB 内存页缓存 (消除磁盘寻道，大幅加速百万级索引检索)
    conn.execute("PRAGMA mmap_size = 1073741824;")    # 1GB 虚拟内存零拷贝映射 (加速磁盘读取 5~10 倍)
    conn.execute("PRAGMA temp_store = MEMORY;")       # 临时表与中间排序放内存，杜绝临时磁盘 IO
    conn.execute("PRAGMA case_sensitive_like = ON;")  # 激活前缀 LIKE 命中主键 B-Tree 索引 (0.1ms 级极速前缀)
    conn.create_function("has_consecutive_same", 2, has_consecutive_same)
    conn.create_function("has_sequential", 3, has_sequential)
    conn.create_function("match_pattern", 2, match_pattern)
    conn.create_function("is_pronounceable", 1, is_pronounceable)
    conn.create_function("REGEXP", 2, sqlite_regexp)
    return conn

def init_db_and_token():
    with DB_LOCK:
        with get_db() as conn:
            # 1. 域名资产表 (包含预计算特征索引字段)
            conn.execute("""
            CREATE TABLE IF NOT EXISTS domains (
                domain TEXT PRIMARY KEY,
                mode TEXT,
                node_id TEXT,
                status TEXT DEFAULT 'available',
                is_starred INTEGER DEFAULT 0,
                reason TEXT,
                max_repeat INTEGER DEFAULT NULL,
                max_seq INTEGER DEFAULT NULL,
                max_seq_asc INTEGER DEFAULT NULL,
                max_seq_desc INTEGER DEFAULT NULL,
                is_palindrome INTEGER DEFAULT NULL,
                patterns TEXT DEFAULT NULL,
                is_pronounceable INTEGER DEFAULT NULL,
                has_vowel INTEGER DEFAULT NULL,
                is_clean INTEGER DEFAULT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            # 2. 节点注册与心跳表
            conn.execute("""
            CREATE TABLE IF NOT EXISTS nodes (
                node_id TEXT PRIMARY KEY,
                ip TEXT,
                os_info TEXT,
                agent_version TEXT,
                status TEXT DEFAULT 'idle',
                current_task_id TEXT,
                mode TEXT,
                shard TEXT,
                scanned INTEGER DEFAULT 0,
                total INTEGER DEFAULT 0,
                speed REAL DEFAULT 0.0,
                available_count INTEGER DEFAULT 0,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            # 3. 扫描任务表 (Master 下发任务)
            conn.execute("""
            CREATE TABLE IF NOT EXISTS tasks (
                task_id TEXT PRIMARY KEY,
                mode TEXT,
                suffix TEXT DEFAULT 'com',
                threads INTEGER DEFAULT 25,
                target_nodes TEXT,
                status TEXT DEFAULT 'running',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            # 4. 任务节点分片分配表
            conn.execute("""
            CREATE TABLE IF NOT EXISTS task_assignments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT,
                node_id TEXT,
                shard_num INTEGER,
                shard_total INTEGER,
                status TEXT DEFAULT 'pending',
                scanned INTEGER DEFAULT 0,
                total INTEGER DEFAULT 0,
                speed REAL DEFAULT 0.0,
                available_count INTEGER DEFAULT 0,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(task_id, node_id)
            );
            """)

            # 5. 系统全局配置表 (存储自生成的安全 Token 等)
            conn.execute("""
            CREATE TABLE IF NOT EXISTS system_config (
                key TEXT PRIMARY KEY,
                value TEXT,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)

            # 6. 临期捡漏池表 (记录扫描顺手捕获的 pendingDelete / redemptionPeriod 域名)
            conn.execute("""
            CREATE TABLE IF NOT EXISTS expiring_domains (
                domain TEXT PRIMARY KEY,
                mode TEXT,
                node_id TEXT,
                epp_status TEXT,
                expires_at TEXT,
                last_checked TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_expiring_status_updated ON expiring_domains(epp_status, updated_at DESC);")

            # 极速复合索引：直击高频列表与分页查询，彻底消除百万级全表排序
            conn.execute("CREATE INDEX IF NOT EXISTS idx_domains_status_created ON domains(status, created_at DESC);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_domains_starred_created ON domains(is_starred, created_at DESC);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_domains_mode_status_created ON domains(mode, status, created_at DESC);")

            # 清理历史冗余重复索引 (已由高质量复合索引覆盖，立省 1GB+ 磁盘空间)
            for old_idx in [
                "idx_domains_mode",
                "idx_domains_status",
                "idx_domains_created",
                "idx_domains_status_mode",
                "idx_domains_starred"
            ]:
                conn.execute(f"DROP INDEX IF EXISTS {old_idx};")

            # FTS5 Trigram 全文检索虚拟表 (外部内容表模式，仅存倒排三元索引，磁盘零冗余)
            conn.execute("""
            CREATE VIRTUAL TABLE IF NOT EXISTS domains_fts USING fts5(
                domain,
                content='domains',
                content_rowid='rowid',
                tokenize='trigram'
            );
            """)
            conn.execute("""
            CREATE TRIGGER IF NOT EXISTS domains_ai AFTER INSERT ON domains BEGIN
                INSERT INTO domains_fts(rowid, domain) VALUES (new.rowid, new.domain);
            END;
            """)
            conn.execute("""
            CREATE TRIGGER IF NOT EXISTS domains_ad AFTER DELETE ON domains BEGIN
                INSERT INTO domains_fts(domains_fts, rowid, domain) VALUES('delete', old.rowid, old.domain);
            END;
            """)

            # 自动迁移 domains 表增加 is_starred 与特征预计算字段
            cur = conn.cursor()
            cur.execute("PRAGMA table_info(domains);")
            domain_cols = {row["name"] for row in cur.fetchall()}
            if "is_starred" not in domain_cols:
                try:
                    conn.execute("ALTER TABLE domains ADD COLUMN is_starred INTEGER DEFAULT 0;")
                    conn.execute("UPDATE domains SET is_starred = 1, status = 'available' WHERE status = 'starred';")
                    conn.execute("UPDATE domains SET status = 'available' WHERE status IN ('purchased', 'discarded');")
                except Exception:
                    pass

            feature_cols = [
                ("max_repeat", "INTEGER DEFAULT NULL"),
                ("max_seq", "INTEGER DEFAULT NULL"),
                ("max_seq_asc", "INTEGER DEFAULT NULL"),
                ("max_seq_desc", "INTEGER DEFAULT NULL"),
                ("is_palindrome", "INTEGER DEFAULT NULL"),
                ("patterns", "TEXT DEFAULT NULL"),
                ("is_pronounceable", "INTEGER DEFAULT NULL"),
                ("has_vowel", "INTEGER DEFAULT NULL"),
                ("is_clean", "INTEGER DEFAULT NULL"),
            ]
            for col, col_type in feature_cols:
                if col not in domain_cols:
                    try:
                        conn.execute(f"ALTER TABLE domains ADD COLUMN {col} {col_type};")
                    except Exception:
                        pass

            conn.execute("CREATE INDEX IF NOT EXISTS idx_domains_repeat ON domains(max_repeat);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_domains_seq ON domains(max_seq);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_domains_seq_asc ON domains(max_seq_asc);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_domains_seq_desc ON domains(max_seq_desc);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_domains_pronounce ON domains(is_pronounceable);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_domains_palindrome ON domains(is_palindrome);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_domains_vowel ON domains(has_vowel);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_domains_clean ON domains(is_clean);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_domains_patterns ON domains(patterns) WHERE patterns IS NOT NULL AND patterns != '';")

            # 自动迁移 nodes 旧表结构
            cur = conn.cursor()
            cur.execute("PRAGMA table_info(nodes);")
            existing_cols = {row["name"] for row in cur.fetchall()}
            for col, col_type in [
                ("ip", "TEXT"), ("os_info", "TEXT"), ("agent_version", "TEXT"),
                ("current_task_id", "TEXT"), ("created_at", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"),
                ("agent_uuid", "TEXT")
            ]:
                if col not in existing_cols:
                    try:
                        conn.execute(f"ALTER TABLE nodes ADD COLUMN {col} {col_type};")
                    except Exception:
                        pass

            try:
                conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_nodes_agent_uuid ON nodes(agent_uuid) WHERE agent_uuid IS NOT NULL;")
            except Exception:
                pass

            # 自动迁移 tasks 旧表结构
            cur.execute("PRAGMA table_info(tasks);")
            task_cols = {row["name"] for row in cur.fetchall()}
            for col, col_type in [
                ("length", "INTEGER DEFAULT 4"),
                ("use_letters", "BOOLEAN DEFAULT 1"),
                ("use_digits", "BOOLEAN DEFAULT 0"),
                ("use_hyphen", "BOOLEAN DEFAULT 0"),
                ("reset_checkpoint", "BOOLEAN DEFAULT 0"),
                ("is_aid", "INTEGER DEFAULT 0"),
                ("parent_task_id", "TEXT DEFAULT NULL"),
                ("storage_filter", "TEXT DEFAULT NULL"),
                ("template", "TEXT DEFAULT NULL")
            ]:
                if col not in task_cols:
                    try:
                        conn.execute(f"ALTER TABLE tasks ADD COLUMN {col} {col_type};")
                    except Exception:
                        pass

            for col, col_type in [
                ("skip_existing", "INTEGER DEFAULT 0")
            ]:
                if col not in task_cols:
                    try:
                        conn.execute(f"ALTER TABLE tasks ADD COLUMN {col} {col_type};")
                    except Exception:
                        pass

            # 自动迁移 task_assignments 旧表结构
            cur.execute("PRAGMA table_info(task_assignments);")
            assign_cols = {row["name"] for row in cur.fetchall()}
            for col, col_type in [
                ("start_idx", "INTEGER DEFAULT NULL"),
                ("end_idx", "INTEGER DEFAULT NULL"),
                ("is_aid", "INTEGER DEFAULT 0"),
                ("aid_for", "TEXT DEFAULT NULL"),
                ("parent_task_id", "TEXT DEFAULT NULL")
            ]:
                if col not in assign_cols:
                    try:
                        conn.execute(f"ALTER TABLE task_assignments ADD COLUMN {col} {col_type};")
                    except Exception:
                        pass

            # 自动校准被尾部窃取分片的 total (确保与 end_idx - start_idx 严格一致，防止被心跳冲刷覆盖)
            conn.execute("""
            UPDATE task_assignments
            SET total = (end_idx - start_idx)
            WHERE start_idx IS NOT NULL AND end_idx IS NOT NULL AND total != (end_idx - start_idx);
            """)

            # 确保 Master Token 存在
            env_token = os.environ.get("HUB_TOKEN", "").strip()
            cur = conn.cursor()
            cur.execute("SELECT value FROM system_config WHERE key = 'agent_token';")
            row = cur.fetchone()

            if env_token:
                final_token = env_token
                conn.execute("""
                INSERT INTO system_config (key, value, updated_at) VALUES ('agent_token', ?, CURRENT_TIMESTAMP)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP;
                """, (final_token,))
            elif row and row[0]:
                final_token = row[0]
            else:
                final_token = secrets.token_hex(16)
                conn.execute("INSERT INTO system_config (key, value) VALUES ('agent_token', ?);", (final_token,))

            conn.commit()
            return final_token

def resolve_node_identity(conn, node_id, agent_uuid):
    """
    双轨节点物理身份决议 (UUID 指纹 + 可读别名绑定):
    1. 若未上报 agent_uuid，保持旧版逻辑直接返回 node_id
    2. 若提供 agent_uuid:
       - 查该 UUID 是否已绑定过某节点名:
         - 若存在，且旧名 != 当前请求 node_id:
           - 检查新名字是否被其他不同 UUID 的节点占用
           - 若未被占用，无缝热改名！同步更新 nodes 和 task_assignments，返回新 node_id
           - 若被占用，自动追加后缀保护: {node_id}_{agent_uuid[-4:]}
         - 若存在且名字未变: 直接返回该名字
       - 若数据库尚未记录该 UUID:
         - 检查当前请求的 node_id 是否已存在且 agent_uuid 为空 (升级平滑静默认领):
           - 绑定该 agent_uuid 到当前 node_id，返回当前 node_id
         - 检查当前请求的 node_id 是否已被其他 UUID 占用:
           - 若已被占用，分配安全别名: {node_id}_{agent_uuid[-4:]}
         - 若 node_id 完全不存在:
           - 正常接纳新节点
    返回: (effective_node_id, bound_agent_uuid)
    """
    if not agent_uuid:
        return node_id, None

    cur = conn.cursor()
    cur.execute("SELECT node_id, agent_uuid FROM nodes WHERE agent_uuid = ?;", (agent_uuid,))
    node_by_uuid = cur.fetchone()

    cur.execute("SELECT node_id, agent_uuid FROM nodes WHERE node_id = ?;", (node_id,))
    node_by_id = cur.fetchone()

    if node_by_uuid:
        old_name = node_by_uuid["node_id"]
        if old_name != node_id:
            # 节点改名场景
            if node_by_id and node_by_id["agent_uuid"] and node_by_id["agent_uuid"] != agent_uuid:
                assigned_name = f"{node_id}_{agent_uuid[-4:]}"
                conn.execute("UPDATE nodes SET node_id = ? WHERE agent_uuid = ?;", (assigned_name, agent_uuid))
                conn.execute("UPDATE task_assignments SET node_id = ? WHERE node_id = ?;", (assigned_name, old_name))
                return assigned_name, agent_uuid
            else:
                conn.execute("UPDATE nodes SET node_id = ? WHERE agent_uuid = ?;", (node_id, agent_uuid))
                conn.execute("UPDATE task_assignments SET node_id = ? WHERE node_id = ?;", (node_id, old_name))
                return node_id, agent_uuid
        return old_name, agent_uuid

    # 首次接入此 UUID
    if node_by_id:
        if not node_by_id["agent_uuid"]:
            # 初次升级静默认领绑定
            conn.execute("UPDATE nodes SET agent_uuid = ? WHERE node_id = ?;", (agent_uuid, node_id))
            return node_id, agent_uuid
        else:
            # 重名冲突，分配防碰撞后缀
            assigned_name = f"{node_id}_{agent_uuid[-4:]}"
            return assigned_name, agent_uuid

    return node_id, agent_uuid

def start_feature_backfill_worker():
    """后台异步计算并补齐存量历史资产的特征索引字段，毫秒级无锁分批，不阻塞主服务"""
    def _worker():
        time.sleep(1.0)
        try:
            with get_db() as conn:
                cur = conn.cursor()
                cur.execute("SELECT COUNT(*) FROM domains WHERE max_repeat IS NULL;")
                unindexed_cnt = cur.fetchone()[0]

            if unindexed_cnt == 0:
                return

            print(f"[{get_beijing_time_str()}] 正在后台为 {unindexed_cnt:,} 个存量资产预计算特征索引 (连字/顺子/回文/双拼/冷门)...")
            batch_size = 5000
            processed = 0
            t0 = time.time()

            while True:
                with get_db() as conn:
                    cur = conn.cursor()
                    cur.execute("SELECT domain FROM domains WHERE max_repeat IS NULL LIMIT ?;", (batch_size,))
                    rows = cur.fetchall()
                    if not rows:
                        break

                    updates = []
                    for r in rows:
                        d_name = r["domain"]
                        f = analyze_domain_features(d_name)
                        updates.append((
                            f["max_repeat"],
                            f["max_seq"],
                            f["max_seq_asc"],
                            f["max_seq_desc"],
                            f["is_palindrome"],
                            f["patterns"],
                            f["is_pronounceable"],
                            f["has_vowel"],
                            f["is_clean"],
                            d_name
                        ))

                    conn.executemany("""
                    UPDATE domains SET
                        max_repeat = ?,
                        max_seq = ?,
                        max_seq_asc = ?,
                        max_seq_desc = ?,
                        is_palindrome = ?,
                        patterns = ?,
                        is_pronounceable = ?,
                        has_vowel = ?,
                        is_clean = ?
                    WHERE domain = ?;
                    """, updates)
                    conn.commit()
                    processed += len(updates)
                    if processed % 50000 == 0 or processed >= unindexed_cnt:
                        pct = min(100, int((processed / unindexed_cnt) * 100))
                        print(f"[{get_beijing_time_str()}] 存量特征索引计算进度: {processed:,} / {unindexed_cnt:,} ({pct}%)")

                time.sleep(0.05)  # 每次微让出锁 50ms，确保节点扫描上报零等待

            cost = round(time.time() - t0, 2)
            print(f"[{get_beijing_time_str()}] 存量资产特征索引构建完成！共处理 {processed:,} 条记录，耗时 {cost} 秒。")
        except Exception as e:
            sys.stderr.write(f"[{get_beijing_time_str()}] 特征索引后台构建异常: {e}\n")

    threading.Thread(target=_worker, daemon=True).start()

def start_wal_checkpoint_worker():
    """定期后台异步平滑冲刷 WAL，防止日志文件无限膨胀（保持在几兆以内，极大消除读放大）"""
    def _checkpoint_loop():
        while True:
            time.sleep(30)
            try:
                with DB_LOCK:
                    with get_db() as conn:
                        conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
            except Exception:
                pass
    t = threading.Thread(target=_checkpoint_loop, daemon=True)
    t.start()

# 大屏与资产统计实时内存镜像缓存 (由后台轻量守护线程按变更节流预计算，API 0 毫秒内存直出)
_STATS_LOCK = threading.Lock()
_STATS_MUTATION_VER = 1
_CACHED_DOMAIN_STATS = {
    "total_available": 0,
    "total_starred": 0,
    "total_purchased": 0,
    "total_registered": 0,
    "today_found": 0,
    "mode_stats": {}
}

def mark_stats_dirty():
    """标记 domains 表发生变更，唤醒统计聚合线程按需刷新（空闲期间 0 空转）"""
    global _STATS_MUTATION_VER
    with _STATS_LOCK:
        _STATS_MUTATION_VER += 1

def start_stats_aggregator_worker():
    """后台按需节流预计算大盘统计：有变更时最多每 10 秒刷新一次，无变更时完全静默（仅 10 分钟兜底校准）"""
    def _loop():
        # 启动后微延时 0.5s 立即预热第一轮
        time.sleep(0.5)
        last_computed_ver = 0
        last_refresh_ts = 0.0
        last_bj_day = -1

        while True:
            try:
                now = time.time()
                bj_day = int((now + 8 * 3600) // 86400)
                with _STATS_LOCK:
                    cur_ver = _STATS_MUTATION_VER

                is_dirty = (cur_ver != last_computed_ver) or (bj_day != last_bj_day)
                need_fallback = (now - last_refresh_ts) >= 600.0

                # 1. 空闲无变更且未到 10 分钟兜底时间：彻底跳过，0 SQL 0 CPU
                if not is_dirty and not need_fallback:
                    time.sleep(2.0)
                    continue

                # 2. 高速入库期节流：距上次刷新不足 10 秒时暂缓，避免频繁全索引扫描吃满单核
                if last_computed_ver != 0 and (now - last_refresh_ts) < 10.0:
                    time.sleep(2.0)
                    continue

                with get_db() as conn:
                    cur = conn.cursor()

                    # 分别走各自索引范围扫描（仅几十行，耗时 < 1ms），避免千万行全表 CASE 扫描
                    cur.execute("SELECT COUNT(*) FROM domains WHERE is_starred = 1;")
                    t_starred = cur.fetchone()[0]

                    cur.execute("SELECT COUNT(*) FROM domains WHERE status = 'purchased';")
                    t_purchased = cur.fetchone()[0]

                    cur.execute("SELECT COUNT(*) FROM domains WHERE status = 'registered';")
                    t_registered = cur.fetchone()[0]

                    # 走 idx_domains_status_created 覆盖二分检索
                    cur.execute("SELECT COUNT(*) FROM domains WHERE status = 'available' AND created_at >= datetime(date('now', '+8 hours'), '-8 hours');")
                    t_found = cur.fetchone()[0]

                    # 走 idx_domains_mode_status_created 覆盖索引快速分组，并直接汇总得出 total_available（省掉重复扫表）
                    cur.execute("SELECT mode, COUNT(*) as cnt FROM domains WHERE status = 'available' GROUP BY mode;")
                    m_stats = {row["mode"] or "unknown": row["cnt"] for row in cur.fetchall()}
                    t_available = sum(m_stats.values())

                    with _STATS_LOCK:
                        _CACHED_DOMAIN_STATS["total_available"] = t_available
                        _CACHED_DOMAIN_STATS["total_starred"] = t_starred
                        _CACHED_DOMAIN_STATS["total_purchased"] = t_purchased
                        _CACHED_DOMAIN_STATS["total_registered"] = t_registered
                        _CACHED_DOMAIN_STATS["today_found"] = t_found
                        _CACHED_DOMAIN_STATS["mode_stats"] = m_stats

                last_computed_ver = cur_ver
                last_refresh_ts = time.time()
                last_bj_day = bj_day
            except Exception:
                pass
            time.sleep(2.0)

    t = threading.Thread(target=_loop, daemon=True)
    t.start()

def start_fts_backfill_worker():
    """后台异步为存量历史资产构建 FTS5 Trigram 全文检索索引，平滑分批，不阻塞主服务与节点扫描"""
    def _worker():
        time.sleep(2.0)
        try:
            with get_db() as conn:
                cur = conn.cursor()
                cur.execute("SELECT COUNT(*) FROM domains_fts;")
                indexed_cnt = cur.fetchone()[0]
                cur.execute("SELECT COUNT(*) FROM domains;")
                total_cnt = cur.fetchone()[0]

            if indexed_cnt >= total_cnt and total_cnt > 0:
                return

            print(f"[{get_beijing_time_str()}] 正在后台初始化构建 FTS5 全文倒排索引 (存量 {total_cnt:,} 个域名)...")
            batch_size = 50000
            t0 = time.time()
            last_rowid = 0
            processed = indexed_cnt

            while True:
                with DB_LOCK:
                    with get_db() as conn:
                        cur = conn.cursor()
                        cur.execute("SELECT rowid, domain FROM domains WHERE rowid > ? ORDER BY rowid ASC LIMIT ?;", (last_rowid, batch_size))
                        rows = cur.fetchall()
                        if not rows:
                            break
                        last_rowid = rows[-1]["rowid"]
                        conn.executemany("INSERT OR IGNORE INTO domains_fts(rowid, domain) VALUES (?, ?);", [(r["rowid"], r["domain"]) for r in rows])
                        conn.commit()
                        processed += len(rows)
                        if processed % 200000 == 0 or processed >= total_cnt:
                            pct = min(100, int((processed / total_cnt) * 100)) if total_cnt > 0 else 100
                            print(f"[{get_beijing_time_str()}] FTS5 全文索引构建进度: {processed:,} / {total_cnt:,} ({pct}%)")

                time.sleep(0.05)  # 每次微让出锁 50ms，确保扫描节点入库零等待

            cost = round(time.time() - t0, 2)
            print(f"[{get_beijing_time_str()}] FTS5 全文检索索引构建完成！共处理 {processed:,} 条记录，耗时 {cost} 秒。")
        except Exception as e:
            sys.stderr.write(f"[{get_beijing_time_str()}] FTS索引后台构建异常: {e}\n")

    threading.Thread(target=_worker, daemon=True).start()

MASTER_TOKEN = init_db_and_token()
print(f"[{get_beijing_time_str()}] Domain Hub 核心数据库已就绪，当前集群通信 Token: {MASTER_TOKEN}")
start_feature_backfill_worker()
start_wal_checkpoint_worker()
start_stats_aggregator_worker()
start_fts_backfill_worker()

MEM_INDEX = MemDomainIndex() if MemDomainIndex is not None else None

def start_mem_index_loader():
    """后台异步加载千万级全内存列式位图索引（不阻塞主端口启动，加载完毕后自动接管查询）"""
    if MEM_INDEX is None or not HAS_NUMPY:
        print(f"[{get_beijing_time_str()}] [MemIndex] 未检测到 NumPy，将继续使用 SQLite 引擎")
        return
    def _loader():
        time.sleep(1.0)
        try:
            print(f"[{get_beijing_time_str()}] [MemIndex] 正在后台预加载全内存列式位图搜索引擎...")
            ok = MEM_INDEX.load_from_sqlite(DB_PATH)
            if ok:
                print(f"[{get_beijing_time_str()}] ⚡ [MemIndex] 全内存列式位图引擎就绪: 已加载 {MEM_INDEX.count:,} 条资产 (耗时 {MEM_INDEX.load_cost}s)")
        except Exception as e:
            sys.stderr.write(f"[{get_beijing_time_str()}] [MemIndex] 加载异常 (已自动降级为 SQLite): {e}\n")
    threading.Thread(target=_loader, daemon=True).start()

start_mem_index_loader()

_BLOOM_LOCK = threading.Lock()
_BLOOM_CACHE = {}  # mode_key -> (mutation_ver, bytes_payload, item_count)
_SHARD_IDX_CACHE = {}  # (mode, suffix, length, l, d, h) -> (mutation_ver, np_array)

def get_shard_bitmap_bytes(target_mode: str, length: int, use_letters: bool, use_digits: bool, use_hyphen: bool, suffix: str, start_idx: int, end_idx: int):
    """获取指定分片区间 [start_idx, end_idx) 的 100KB 级精确 1-bit 位图 (0误判)"""
    if build_shard_bitmap_bytes is None:
        return None
    cache_key = (target_mode, suffix, length, use_letters, use_digits, use_hyphen)
    with _STATS_LOCK:
        cur_ver = _STATS_MUTATION_VER

    with _BLOOM_LOCK:
        cached = _SHARD_IDX_CACHE.get(cache_key)
        if cached and cached[0] == cur_ver:
            g_idxs = cached[1]
        else:
            g_idxs = None
            if MEM_INDEX is not None and MEM_INDEX.ready:
                res = MEM_INDEX.build_mode_index_array(target_mode, length, use_letters, use_digits, use_hyphen, suffix)
                if res is not None:
                    g_idxs, _ = res
            if g_idxs is None and slug_to_domain_index is not None:
                with get_db() as conn:
                    cur = conn.cursor()
                    cur.execute("SELECT domain FROM domains WHERE mode = ? AND status IN ('available', 'purchased');", (target_mode,))
                    arr = []
                    for r in cur.fetchall():
                        dom = r[0]
                        if suffix and not dom.endswith("." + suffix):
                            continue
                        idx = slug_to_domain_index(dom.split(".")[0], length, use_letters, use_digits, use_hyphen)
                        if idx is not None:
                            arr.append(idx)
                    g_idxs = arr
            if len(_SHARD_IDX_CACHE) >= 4:
                _SHARD_IDX_CACHE.clear()
            _SHARD_IDX_CACHE[cache_key] = (cur_ver, g_idxs)

    payload = build_shard_bitmap_bytes(g_idxs, start_idx, end_idx)
    return payload, len(g_idxs)

def get_or_build_bloom_bytes(target_mode: str = ""):
    """获取或构建针对指定 mode 的本地已收录资产布隆过滤器 (带并发单飞与内存缓存)"""
    mode_key = target_mode if (target_mode and target_mode != "all" and not target_mode.startswith("tpl_")) else "__all__"
    with _STATS_LOCK:
        cur_ver = _STATS_MUTATION_VER

    with _BLOOM_LOCK:
        cached = _BLOOM_CACHE.get(mode_key)
        if cached and cached[0] == cur_ver:
            return cached[1], cached[2]

        # 优先从 MemDomainIndex 极速构建
        if MEM_INDEX is not None and MEM_INDEX.ready:
            res = MEM_INDEX.build_bloom_bytes("" if mode_key == "__all__" else mode_key)
            if res is not None:
                payload, cnt, _ = res
                if len(_BLOOM_CACHE) >= 4:
                    _BLOOM_CACHE.clear()
                _BLOOM_CACHE[mode_key] = (cur_ver, payload, cnt)
                return payload, cnt

        # 降级：从 SQLite 读取
        with get_db() as conn:
            cur = conn.cursor()
            if mode_key == "__all__":
                cur.execute("SELECT domain FROM domains WHERE status IN ('available', 'purchased');")
            else:
                cur.execute("SELECT domain FROM domains WHERE mode = ? AND status IN ('available', 'purchased');", (mode_key,))
            doms = [r[0] for r in cur.fetchall()]
        if build_bloom_from_domains is None:
            return b"", 0
        payload = build_bloom_from_domains(doms)
        if len(_BLOOM_CACHE) >= 4:
            _BLOOM_CACHE.clear()
        _BLOOM_CACHE[mode_key] = (cur_ver, payload, len(doms))
        return payload, len(doms)

def get_current_token():
    env_token = os.environ.get("HUB_TOKEN", "").strip()
    if env_token:
        return env_token
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT value FROM system_config WHERE key = 'agent_token';")
        row = cur.fetchone()
        return row[0] if row else MASTER_TOKEN

def dns_has_record(domain):
    """步骤 1: 极速本地 DNS 预检 (毫秒级过滤 85%~90% 已解析占用域名，0 消耗 RDAP 配额)"""
    lookup_name = domain if domain.endswith(".") else f"{domain}."
    try:
        socket.getaddrinfo(lookup_name, 80, socket.AF_INET, socket.SOCK_STREAM)
        return True
    except socket.gaierror:
        return False
    except Exception:
        return False

def dns_resolve_info(domain):
    """尝试获取 DNS 解析 IP 列表"""
    lookup_name = domain if domain.endswith(".") else f"{domain}."
    try:
        addrinfo = socket.getaddrinfo(lookup_name, 80, socket.AF_INET, socket.SOCK_STREAM)
        ips = list(set([x[4][0] for x in addrinfo]))
        return True, ips
    except Exception:
        return False, []

# 5分钟轻量内存短缓存 (防止高频重复穿透同一域名，杜绝上游封禁)
INSPECT_CACHE = {}
INSPECT_CACHE_LOCK = threading.Lock()

def get_cached_inspect(domain):
    now = time.time()
    with INSPECT_CACHE_LOCK:
        if domain in INSPECT_CACHE:
            res, exp = INSPECT_CACHE[domain]
            if now < exp:
                return dict(res)
            del INSPECT_CACHE[domain]
    return None

def set_cached_inspect(domain, result, ttl=300):
    now = time.time()
    with INSPECT_CACHE_LOCK:
        if len(INSPECT_CACHE) > 3000:
            expired = [k for k, (_, exp) in INSPECT_CACHE.items() if now >= exp]
            for k in expired:
                del INSPECT_CACHE[k]
            if len(INSPECT_CACHE) > 3000:
                INSPECT_CACHE.clear()
        INSPECT_CACHE[domain] = (result, now + ttl)

def check_verisign_rdap(domain):
    """权威复检：查询 Verisign 官方 RDAP (携带 SSL 优化与快速超时，支持 com 与 net 双顶级域)"""
    prefix = domain.split(".")[0].lower()
    if prefix in ICANN_RESERVED_PREFIXES:
        return False, "ICANN 官方全局法定保留 (禁止公众注册)"

    tld = "net" if domain.lower().endswith(".net") else "com"
    url = f"https://rdap.verisign.com/{tld}/v1/domain/{domain.lower()}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "DomainHub-Verifier/1.0", "Accept": "application/rdap+json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=3.5, context=ssl_context) as resp:
            if resp.status == 200:
                return False, "已注册 (RDAP返回200)"
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return True, "未注册 (RDAP返回404)"
        elif e.code == 429:
            return False, "RDAP触发频率限制(429)"
        return False, f"HTTP状态: {e.code}"
    except Exception as e:
        return False, f"网络错误: {str(e)}"
    return False, "未知状态"

def check_domain_availability(domain):
    """
    智能存活性复验流水线:
    步骤 1: 毫秒级本地 DNS 预检 (若已解析 IP/NS，100% 确认已被注册，0 消耗 RDAP 配额)
    步骤 2: DNS 无记录时，穿透 Verisign 官方 RDAP 进行权威核实
    """
    if dns_has_record(domain):
        return False, "已注册 (DNS解析命中)"
    return check_verisign_rdap(domain)

def inspect_domain_rdap(domain):
    """单域名权威穿透深度查验 (Verisign RDAP 权威根库，支持 DNS 预检、智能降级与 5 分钟内存缓存)"""
    domain = domain.lower().strip()
    prefix = domain.split(".")[0].lower()
    if prefix in ICANN_RESERVED_PREFIXES:
        return {
            "available": False,
            "reason": "ICANN 官方全局法定保留 (禁止公众注册)",
            "rdap": {
                "registrar": "ICANN / IGO / Red Cross 国际条约官方保留",
                "created_at": "永久法定保留",
                "expires_at": "永久法定保留",
                "updated_at": "",
                "nameservers": [],
                "statuses": ["icann reserved", "prohibited registration"],
                "resolved_ips": []
            }
        }

    cached = get_cached_inspect(domain)
    if cached:
        cached["is_cached"] = True
        return cached

    # 1. 毫秒级 DNS 解析预检
    dns_active, dns_ips = dns_resolve_info(domain)

    # 2. 尝试向 Verisign 权威 RDAP 发起穿透查验 (自动适配 com / net 根库)
    tld = "net" if domain.lower().endswith(".net") else "com"
    url = f"https://rdap.verisign.com/{tld}/v1/domain/{domain}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "DomainHub-Inspector/2.0", "Accept": "application/rdap+json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0, context=ssl_context) as resp:
            if resp.status == 200:
                body = resp.read().decode("utf-8", errors="replace")
                data = json.loads(body)

                # 解析注册商 Registrar
                registrar = "未知注册商"
                for ent in data.get("entities", []):
                    if "registrar" in ent.get("roles", []):
                        vcard = ent.get("vcardArray", [])
                        if len(vcard) > 1:
                            for item in vcard[1]:
                                if len(item) > 3 and item[0] == "fn":
                                    registrar = item[3]
                                    break

                # 解析关键时间节点 Events
                events = {}
                for ev in data.get("events", []):
                    action = ev.get("eventAction", "")
                    date_val = ev.get("eventDate", "")
                    if action and date_val:
                        clean_date = date_val.replace("T", " ").replace("Z", "").split(".")[0]
                        events[action] = clean_date

                # 解析 DNS Nameservers
                nameservers = []
                for ns in data.get("nameservers", []):
                    ns_name = ns.get("ldhName")
                    if ns_name:
                        nameservers.append(ns_name.lower())

                # 解析域名状态
                statuses = data.get("status", [])

                res = {
                    "available": False,
                    "reason": f"已注册 · 注册商: {registrar}",
                    "rdap": {
                        "registrar": registrar,
                        "created_at": events.get("registration", ""),
                        "expires_at": events.get("expiration", ""),
                        "updated_at": events.get("last changed", ""),
                        "nameservers": nameservers,
                        "statuses": statuses,
                        "resolved_ips": dns_ips
                    }
                }
                set_cached_inspect(domain, res, ttl=300)
                return res
    except urllib.error.HTTPError as e:
        if e.code == 404:
            res = {
                "available": True,
                "reason": "404 权威未注册 (可立即抢注)",
                "rdap": None
            }
            set_cached_inspect(domain, res, ttl=300)
            return res
        elif e.code == 429:
            # 智能降级保护：如果 RDAP 429 限流，但本地 DNS 已经解析出有效 IP，则 100% 确认已注册
            if dns_active:
                res = {
                    "available": False,
                    "reason": f"已注册 · DNS正常解析 (已解析 IP: {', '.join(dns_ips[:2])})",
                    "rdap": {
                        "registrar": "未知 (RDAP受限降级)",
                        "created_at": "",
                        "expires_at": "",
                        "updated_at": "",
                        "nameservers": dns_ips,
                        "statuses": ["active (DNS resolved)"],
                        "resolved_ips": dns_ips
                    }
                }
                set_cached_inspect(domain, res, ttl=180)
                return res
            return {
                "available": None,
                "error": "Verisign RDAP 接口触发访问频率限制，请稍候重试",
                "reason": "429 访问受限"
            }
        return {
            "available": None,
            "error": f"RDAP 权威根服务器返回 HTTP {e.code}",
            "reason": f"HTTP {e.code}"
        }
    except Exception as e:
        # 网络异常时，如果 DNS 已经命中，同样优雅降级为已注册
        if dns_active:
            res = {
                "available": False,
                "reason": f"已注册 · DNS正常解析 (已解析 IP: {', '.join(dns_ips[:2])})",
                "rdap": {
                    "registrar": "未知 (网络异常降级)",
                    "created_at": "",
                    "expires_at": "",
                    "updated_at": "",
                    "nameservers": dns_ips,
                    "statuses": ["active (DNS resolved)"],
                    "resolved_ips": dns_ips
                }
            }
            set_cached_inspect(domain, res, ttl=180)
            return res
        return {
            "available": None,
            "error": f"网络连线异常: {str(e)}",
            "reason": "网络异常"
        }

    return {
        "available": None,
        "error": "未能获取权威状态",
        "reason": "未知异常"
    }

def resolve_candidate_modes(selected_lengths, chk_letter, chk_digit, chk_hyphen):
    """根据多选长度和字符组成，精准解析为数据库标准 mode 列表，直接命中复合覆盖索引"""
    all_or_none = (chk_letter and chk_digit and chk_hyphen) or (not chk_letter and not chk_digit and not chk_hyphen)

    if all_or_none:
        types = ["letter", "num", "mix", "letter-", "num-", "mix-"]
    else:
        bases = []
        if chk_letter and chk_digit:
            bases = ["mix"]
        elif chk_letter:
            bases = ["letter"]
        elif chk_digit:
            bases = ["num"]
        else:
            bases = ["letter", "num", "mix"]

        if chk_hyphen:
            types = [f"{b}-" for b in bases]
        else:
            types = bases

    target_lengths = selected_lengths if selected_lengths else [3, 4, 5, 6, 7, 8]
    modes = []
    for l in target_lengths:
        for t in types:
            modes.append(f"{l}{t}")
    return modes

BATCH_RECHECK_STATE = {
    "is_running": False,
    "mode": "",
    "total": 0,
    "checked": 0,
    "taken": 0,
    "still_available": 0,
    "current_domain": "",
    "started_at": None,
    "finished_at": None,
    "target_nodes": []
}

def start_batch_recheck(mode="all", nodes=None):
    global BATCH_RECHECK_STATE
    if BATCH_RECHECK_STATE["is_running"]:
        return False, "已有正在执行的批量复验任务"

    with get_db() as conn:
        cur = conn.cursor()
        if mode and mode != "all":
            cur.execute("SELECT domain FROM domains WHERE status = 'available' AND mode = ?;", (mode,))
        else:
            cur.execute("SELECT domain FROM domains WHERE status = 'available';")
        target_domains = [row["domain"] for row in cur.fetchall()]

    if not target_domains:
        return False, "当前模式下没有可复核的未注册域名"

    assigned_nodes = list(nodes) if nodes else []

    BATCH_RECHECK_STATE = {
        "is_running": True,
        "mode": mode,
        "total": len(target_domains),
        "checked": 0,
        "taken": 0,
        "still_available": 0,
        "current_domain": "",
        "started_at": datetime.now().isoformat(),
        "finished_at": None,
        "target_nodes": assigned_nodes
    }

    def _worker():
        global BATCH_RECHECK_STATE
        import concurrent.futures

        batch_buffer = []

        def flush_batch(items):
            if not items:
                return
            with get_db() as conn:
                for dom, is_avail, reason in items:
                    if not is_avail:
                        conn.execute("""
                        UPDATE domains SET status = 'registered', reason = ?, updated_at = CURRENT_TIMESTAMP
                        WHERE domain = ?;
                        """, (reason, dom))
                    else:
                        conn.execute("""
                        UPDATE domains SET reason = ?, updated_at = CURRENT_TIMESTAMP
                        WHERE domain = ?;
                        """, (reason, dom))
                conn.commit()
            mark_stats_dirty()
            if MEM_INDEX is not None and MEM_INDEX.ready:
                for dom, is_avail, _ in items:
                    if not is_avail:
                        MEM_INDEX.update_status(dom, status="registered")

        try:
            node_count = len(assigned_nodes) if assigned_nodes else 1
            max_workers = max(4, min(32, node_count * 4))
            max_in_flight = max_workers * 2
            in_flight = {}

            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
                for d in target_domains:
                    if not BATCH_RECHECK_STATE["is_running"]:
                        break

                    fut = executor.submit(check_domain_availability, d)
                    in_flight[fut] = d
                    time.sleep(0.04)

                    if len(in_flight) >= max_in_flight:
                        done, _ = concurrent.futures.wait(
                            in_flight.keys(), return_when=concurrent.futures.FIRST_COMPLETED
                        )
                        for f in done:
                            dom = in_flight.pop(f)
                            BATCH_RECHECK_STATE["current_domain"] = dom
                            try:
                                is_avail, reason = f.result()
                            except Exception:
                                is_avail, reason = True, "复验异常跳过"

                            BATCH_RECHECK_STATE["checked"] += 1
                            if not is_avail:
                                BATCH_RECHECK_STATE["taken"] += 1
                            else:
                                BATCH_RECHECK_STATE["still_available"] += 1
                            batch_buffer.append((dom, is_avail, reason))

                            if len(batch_buffer) >= 50:
                                flush_batch(batch_buffer)
                                batch_buffer.clear()

                # 处理队列中剩余任务
                while in_flight:
                    done, _ = concurrent.futures.wait(
                        in_flight.keys(), return_when=concurrent.futures.FIRST_COMPLETED
                    )
                    for f in done:
                        dom = in_flight.pop(f)
                        BATCH_RECHECK_STATE["current_domain"] = dom
                        try:
                            is_avail, reason = f.result()
                        except Exception:
                            is_avail, reason = True, "复验异常跳过"

                        BATCH_RECHECK_STATE["checked"] += 1
                        if not is_avail:
                            BATCH_RECHECK_STATE["taken"] += 1
                        else:
                            BATCH_RECHECK_STATE["still_available"] += 1
                        batch_buffer.append((dom, is_avail, reason))

                        if len(batch_buffer) >= 50:
                            flush_batch(batch_buffer)
                            batch_buffer.clear()

                if batch_buffer:
                    flush_batch(batch_buffer)
                    batch_buffer.clear()
        finally:
            BATCH_RECHECK_STATE["is_running"] = False
            BATCH_RECHECK_STATE["finished_at"] = datetime.now().isoformat()

    threading.Thread(target=_worker, daemon=True).start()
    return True, f"已启动对 {len(target_domains)} 个存量域名的权威复验"

# ----------------- 临期捡漏池与飞书群机器人通知 -----------------

GOLDEN_EXPIRING_WORDS = frozenset({
    # 2-letter high-value roots (AI / Tech / Finance / Brand)
    "ai", "bi", "ci", "db", "dc", "de", "di", "do", "dr", "dv", "dx",
    "ed", "eh", "em", "en", "er", "es", "et", "eu", "ex", "ez",
    "fa", "fi", "fx", "go", "hd", "hi", "hr", "id", "if", "im", "in",
    "io", "ip", "iq", "ir", "is", "it", "js", "la", "le", "lo", "lp",
    "ma", "me", "mi", "ml", "mo", "mr", "ms", "my",
    "na", "ne", "no", "ny", "of", "oh", "ok", "on", "op", "or", "os", "ox", "oz",
    "pc", "pi", "pm", "po", "pr", "pro", "qa", "qc", "qr",
    "re", "rm", "rx", "sa", "sd", "se", "sf", "si", "so", "sq", "ss", "st",
    "ta", "tc", "td", "te", "ti", "to", "tv", "tx",
    "ui", "uk", "un", "up", "ur", "us", "ux",
    "vc", "vi", "vm", "vo", "vp", "vr", "vs", "vx",
    "we", "wo", "wx", "xr", "xx", "ye", "yo", "za", "ze", "zk", "zo",
    # 3-letter high-value words & roots
    "ace", "act", "add", "ads", "age", "ago", "aid", "aim", "air", "all",
    "amp", "and", "ant", "any", "api", "app", "arc", "are", "ark", "arm",
    "art", "ash", "ask", "ate", "atm", "auto", "ava", "ave", "awe", "axe",
    "bad", "bag", "ban", "bar", "bat", "bay", "bed", "bee", "beg", "bet",
    "bid", "big", "bin", "bio", "bit", "biz", "bob", "bot", "box", "boy",
    "bud", "bug", "bus", "buy", "bye",
    "cab", "cad", "cam", "can", "cap", "car", "cat", "ceo", "cfo", "chi",
    "cli", "cms", "cod", "cog", "com", "con", "cop", "cot", "cow", "cpu",
    "crm", "cry", "css", "cub", "cue", "cup", "cur", "cut",
    "dab", "dad", "dam", "dan", "dao", "day", "def", "den", "dev", "dew",
    "dex", "did", "die", "dig", "dim", "din", "dip", "dna", "doc", "doe",
    "dog", "dom", "dot", "dry", "dub", "due", "dug", "duo", "dye",
    "ear", "eat", "ebb", "eco", "edu", "eel", "egg", "ego", "elf", "elk",
    "elm", "end", "env", "eon", "era", "erg", "err", "erp", "eth", "eve",
    "eye",
    "fab", "fad", "fan", "far", "fat", "fax", "fed", "fee", "fen", "few",
    "fib", "fig", "fin", "fir", "fit", "fix", "flu", "fly", "fob", "foe",
    "fog", "for", "fox", "fry", "fun", "fur",
    "gab", "gag", "gal", "gap", "gas", "gay", "gel", "gem", "gen", "get",
    "gig", "gin", "git", "god", "got", "gov", "gpu", "gum", "gun", "gut",
    "guy", "gym",
    "had", "hag", "ham", "han", "has", "hat", "hay", "hem", "hen", "her",
    "hew", "hex", "hey", "hid", "him", "hip", "his", "hit", "hob", "hod",
    "hog", "hop", "hot", "how", "hub", "hue", "hug", "hum", "hut",
    "ice", "icy", "ide", "ids", "iff", "ilk", "ill", "imp", "inc", "ink",
    "inn", "ion", "iot", "ire", "irk", "iso", "its", "ivy",
    "jab", "jag", "jam", "jar", "jaw", "jay", "jet", "jig", "job", "joe",
    "jog", "jot", "joy", "jug", "jut",
    "keg", "ken", "key", "kid", "kin", "kit", "kyc",
    "lab", "lac", "lad", "lag", "lam", "lap", "law", "lax", "lay", "lea",
    "led", "lee", "leg", "let", "lex", "lib", "lid", "lie", "lip", "lit",
    "llm", "lob", "log", "lop", "lot", "low", "lug", "lux", "lye",
    "mac", "mad", "mag", "man", "map", "mar", "mat", "maw", "max", "may",
    "med", "men", "met", "mew", "mic", "mid", "mix", "mob", "mod", "mom",
    "mon", "moo", "mop", "mot", "mow", "mud", "mug", "mum",
    "nab", "nag", "nap", "nav", "nay", "neb", "net", "new", "nft", "nib",
    "nil", "nip", "nit", "nix", "nod", "non", "nor", "not", "now", "nth",
    "nub", "nun", "nut",
    "oak", "oar", "oat", "odd", "ode", "off", "oft", "ohm", "oil", "old",
    "ole", "one", "ops", "opt", "orb", "ore", "org", "orm", "our", "out",
    "ova", "owe", "owl", "own", "oxo",
    "pad", "pal", "pan", "pap", "par", "pat", "paw", "pay", "pea", "peg",
    "pen", "pep", "per", "pet", "pew", "phi", "pic", "pie", "pig", "pin",
    "pip", "pit", "pix", "ply", "pod", "poi", "pol", "pop", "pot", "pow",
    "pro", "pry", "pub", "pug", "pun", "pup", "pus", "put",
    "qat", "qua",
    "rad", "rag", "ram", "ran", "rap", "rat", "raw", "ray", "red", "ref",
    "reg", "rem", "rep", "res", "rev", "rho", "rib", "rid", "rig", "rim",
    "rip", "rob", "rod", "roe", "rom", "rot", "row", "rub", "rug", "rum",
    "run", "rut", "rye",
    "sac", "sad", "sag", "sal", "sap", "sat", "saw", "sax", "say", "sdk",
    "sea", "sec", "see", "seo", "set", "sew", "sex", "she", "shy", "sib",
    "sic", "sin", "sip", "sir", "sis", "sit", "six", "ska", "ski", "sky",
    "sly", "sob", "sod", "sol", "son", "sop", "sot", "sow", "sox", "soy",
    "spa", "spy", "sql", "src", "ssh", "ssl", "sub", "sue", "sum", "sun",
    "sup", "sys",
    "tab", "tad", "tag", "tan", "tap", "tar", "tat", "tax", "tea", "tec",
    "ted", "tee", "tel", "ten", "the", "thy", "tic", "tie", "til", "tin",
    "tip", "tit", "toe", "tog", "tom", "ton", "too", "top", "tor", "tot",
    "tow", "toy", "try", "tub", "tug", "tun", "two", "txs",
    "ufo", "ugh", "uke", "urn", "usa", "usb", "usd", "use", "ute",
    "vac", "van", "vat", "vet", "vex", "via", "vid", "vie", "vim", "vip",
    "vis", "voe", "vow", "vpn", "vps",
    "wad", "wag", "wan", "war", "was", "wat", "wax", "way", "web", "wed",
    "wee", "wet", "who", "why", "wig", "win", "wit", "woe", "wok", "won",
    "woo", "wow", "wry", "www",
    "xml", "xyz",
    "yak", "yam", "yap", "yaw", "yea", "yen", "yes", "yet", "yew", "yin",
    "yip", "yob", "yod", "you", "yow", "yuk", "yum", "yup",
    "zag", "zap", "zed", "zee", "zen", "zig", "zip", "zit", "zoo",
    # 4-letter high-value words & roots
    "able", "acid", "acme", "acre", "aged", "agio", "aide", "ally", "also",
    "alto", "amid", "ammo", "anal", "anew", "ante", "anti", "apex", "arch",
    "area", "aria", "army", "arts", "atom", "aunt", "aura", "auth", "auto",
    "avid", "away", "axis",
    "baby", "back", "bail", "bait", "bake", "bald", "bale", "ball", "balm",
    "band", "bane", "bang", "bank", "bare", "bark", "barn", "base", "bash",
    "bask", "bass", "bath", "bead", "beak", "beam", "bean", "bear", "beat",
    "beck", "beef", "been", "beer", "bell", "belt", "bend", "bent", "berg",
    "best", "beta", "bias", "bike", "bile", "bill", "bind", "bird", "bite",
    "blog", "blot", "blow", "blue", "blur", "boar", "boat", "body", "boil",
    "bold", "bolt", "bomb", "bond", "bone", "book", "boom", "boon", "boot",
    "bore", "born", "boss", "both", "bout", "bowl", "brad", "brag", "bran",
    "brew", "brim", "buck", "buff", "bulb", "bulk", "bull", "bump", "bung",
    "bunk", "burn", "burp", "bury", "bush", "bust", "busy", "byte",
    "cafe", "cage", "cake", "calf", "call", "calm", "came", "camp", "cane",
    "cant", "cape", "card", "care", "carp", "cart", "case", "cash", "cast",
    "cave", "cell", "cent", "chad", "chat", "chef", "chem", "chew", "chic",
    "chin", "chip", "chop", "cite", "city", "clad", "clam", "clan", "clap",
    "claw", "clay", "clip", "clog", "club", "clue", "coal", "coat", "coax",
    "code", "coil", "coin", "coke", "cold", "cole", "colt", "coma", "comb",
    "come", "comp", "cone", "cook", "cool", "coop", "cope", "copy", "cord",
    "core", "cork", "corn", "corp", "cost", "cosy", "coup", "cove", "crab",
    "cram", "crew", "crib", "crop", "crow", "crud", "cube", "cult", "curb",
    "curd", "cure", "curl", "cute", "cyst",
    "dame", "damn", "damp", "dare", "dark", "darn", "dart", "dash", "data",
    "date", "dawn", "days", "dead", "deaf", "deal", "dean", "dear", "debt",
    "deck", "deed", "deem", "deep", "deer", "defi", "deli", "demo", "dent",
    "deny", "desk", "dial", "dice", "diet", "dime", "dine", "ding", "dire",
    "dirt", "disc", "dish", "disk", "dive", "dock", "docs", "doer", "does",
    "dole", "doll", "dome", "done", "doom", "door", "dope", "dose", "dote",
    "dove", "down", "doze", "drab", "drag", "draw", "drew", "drip", "drop",
    "drug", "drum", "dual", "duck", "duct", "dude", "duel", "duet", "duke",
    "dull", "duly", "dumb", "dump", "dune", "dung", "dunk", "dusk", "dust",
    "duty", "dyed", "dyer",
    "each", "earl", "earn", "ease", "east", "easy", "eats", "echo", "edge",
    "edit", "eels", "eggs", "else", "emir", "emit", "ends", "envy", "epic",
    "euro", "even", "ever", "evil", "exam", "exec", "exit", "expo", "eyed",
    "eyes",
    "face", "fact", "fade", "fail", "fair", "fake", "fall", "fame", "fang",
    "fare", "farm", "fast", "fate", "fawn", "faze", "fear", "feat", "feed",
    "feel", "fees", "feet", "fell", "felt", "fend", "fern", "fest", "feud",
    "fiat", "file", "fill", "film", "find", "fine", "fink", "fire", "firm",
    "fish", "fist", "five", "flag", "flak", "flap", "flat", "flaw", "flax",
    "flay", "flea", "fled", "flee", "flew", "flex", "flip", "flit", "flog",
    "flop", "flow", "flue", "flux", "foam", "foil", "fold", "folk", "fond",
    "font", "food", "fool", "foot", "ford", "fore", "fork", "form", "fort",
    "foul", "four", "fowl", "foxy", "frat", "fray", "free", "fret", "frog",
    "from", "fuel", "full", "fume", "fund", "funk", "furl", "fury", "fuse",
    "fuss", "fuzz",
    "gain", "gait", "gala", "gale", "gall", "game", "gang", "gape", "garb",
    "gate", "gave", "gawk", "gaze", "gear", "geek", "gems", "gene", "gent",
    "germ", "gift", "gild", "gill", "gilt", "girl", "gist", "give", "glad",
    "glee", "glen", "glib", "glob", "glop", "glow", "glue", "glum", "glut",
    "gnat", "gnaw", "goal", "goat", "gold", "golf", "gone", "gong", "good",
    "goof", "gore", "gory", "gosh", "goth", "gout", "gown", "grab", "grad",
    "gram", "gray", "grew", "grey", "grid", "grim", "grin", "grip", "grit",
    "grow", "grub", "gulf", "gull", "gulp", "gums", "guru", "gush", "gust",
    "guys", "gyms",
    "hack", "hail", "hair", "hale", "half", "hall", "halo", "halt", "hams",
    "hand", "hang", "hard", "hare", "hark", "harm", "harp", "hart", "hash",
    "haste", "hate", "hath", "haul", "have", "hawk", "haze", "hazy", "head",
    "heal", "heap", "hear", "heat", "heed", "heel", "heft", "heir", "held",
    "hell", "helm", "help", "hemp", "hens", "herb", "herd", "here", "hero",
    "hews", "hide", "high", "hike", "hill", "hilt", "hind", "hint", "hire",
    "hiss", "hive", "hoax", "hobo", "hock", "hold", "hole", "holy", "home",
    "homo", "hone", "honk", "hood", "hoof", "hook", "hoop", "hoot", "hope",
    "horn", "hose", "host", "hour", "hove", "howl", "hubs", "huck", "hued",
    "huff", "huge", "hulk", "hull", "hump", "hung", "hunk", "hunt", "hurl",
    "hurt", "hush", "husk", "hymn", "hype",
    "iced", "icon", "idea", "idle", "idly", "idol", "iffy", "ills", "inch",
    "info", "inks", "inky", "inns", "into", "ions", "iris", "iron", "isle",
    "item",
    "jack", "jade", "jail", "jamb", "jape", "jars", "java", "jaws", "jazz",
    "jean", "jeep", "jeer", "jell", "jerk", "jest", "jibe", "jilt", "jinx",
    "jive", "jobs", "jock", "join", "joke", "jolt", "jots", "jowl", "joys",
    "judo", "jugs", "jump", "june", "junk", "jury", "just", "jute", "juts",
    "kale", "keel", "keen", "keep", "kelp", "kept", "keys", "kick", "kids",
    "kill", "kiln", "kilt", "kind", "king", "kink", "kiss", "kite", "kits",
    "kiwi", "knee", "knew", "knit", "knob", "knot", "know", "koan", "kudo",
    "labs", "lace", "lack", "lads", "lady", "lags", "laid", "lain", "lair",
    "lake", "lamb", "lame", "lamp", "land", "lane", "laps", "lard", "lark",
    "lash", "lass", "last", "late", "lath", "laud", "lava", "lawn", "laws",
    "lays", "laze", "lazy", "lead", "leaf", "leak", "lean", "leap", "lear",
    "leek", "leer", "lees", "left", "legs", "lend", "lens", "lent", "less",
    "lest", "lets", "levy", "lewd", "liar", "lick", "lids", "lied", "lien",
    "lies", "life", "lift", "like", "lilt", "lily", "limb", "lime", "limp",
    "line", "link", "lint", "lion", "lips", "lisp", "list", "lite", "live",
    "load", "loaf", "loam", "loan", "lobe", "lobs", "loch", "lock", "lode",
    "loft", "logo", "logs", "loin", "lone", "long", "look", "loom", "loon",
    "loop", "loot", "lope", "lord", "lore", "lorn", "lose", "loss", "lost",
    "lots", "loud", "lout", "love", "lows", "luau", "lube", "luck", "luff",
    "luge", "lugs", "lull", "lump", "lune", "lung", "lure", "lurk", "lush",
    "lust", "lute", "luxe", "lynx", "lyre",
    "mace", "mach", "made", "mage", "magi", "maid", "mail", "main", "make",
    "male", "mall", "malt", "mama", "mane", "many", "maps", "mare", "mark",
    "marl", "mars", "mart", "mash", "mask", "mass", "mast", "mate", "math",
    "mats", "maul", "maxi", "mayo", "maze", "mead", "meal", "mean", "meat",
    "meek", "meet", "meld", "melt", "meme", "memo", "mend", "menu", "meow",
    "mere", "mesa", "mesh", "mess", "meta", "mete", "mewl", "mice", "midi",
    "mien", "mike", "mild", "mile", "milk", "mill", "mime", "mind", "mine",
    "mini", "mink", "mint", "minx", "mire", "mirk", "miss", "mist", "mite",
    "mitt", "moan", "moat", "mobs", "mock", "mode", "mods", "mold", "mole",
    "molt", "moms", "monk", "mono", "mood", "moon", "moor", "moot", "mope",
    "mops", "more", "morn", "moss", "most", "mote", "moth", "move", "mown",
    "much", "muck", "muds", "muff", "mugs", "mule", "mull", "mums", "murk",
    "muse", "mush", "musk", "must", "mute", "mutt", "myth",
    "nabs", "nags", "nail", "name", "nape", "naps", "narc", "nary", "nave",
    "navy", "near", "neat", "neck", "need", "neon", "nerd", "nest", "nets",
    "news", "newt", "next", "nibs", "nice", "nick", "nigh", "nine", "nips",
    "nits", "node", "nods", "noel", "noir", "none", "nook", "noon", "norm",
    "nose", "nosy", "note", "noun", "nova", "nubs", "nude", "nuke", "null",
    "numb", "nuns", "nuts",
    "oafs", "oaks", "oars", "oath", "oats", "obey", "oboe", "odds", "odes",
    "odor", "offs", "ogle", "ogre", "ohms", "oils", "oily", "oink", "okay",
    "okra", "olds", "oleo", "omen", "omit", "once", "ones", "only", "onto",
    "onus", "onyx", "oops", "ooze", "opal", "open", "opts", "opus", "oral",
    "orbs", "orca", "ores", "orgy", "ouch", "ours", "oust", "outs", "ouzo",
    "oval", "oven", "over", "owed", "owes", "owls", "owns", "oxen",
    "pace", "pack", "pact", "pads", "page", "paid", "pail", "pain", "pair",
    "pale", "pall", "palm", "pals", "pane", "pang", "pans", "pant", "papa",
    "pare", "park", "part", "pass", "past", "pate", "path", "pats", "pave",
    "pawn", "paws", "pays", "peak", "peal", "pear", "peas", "peat", "peck",
    "peek", "peel", "peen", "peep", "peer", "pegs", "pelt", "pend", "pens",
    "pent", "peon", "peps", "perk", "perm", "pert", "peso", "pest", "pets",
    "pews", "phew", "pica", "pick", "pics", "pied", "pier", "pies", "pigs",
    "pike", "pile", "pill", "pimp", "pine", "ping", "pink", "pins", "pint",
    "pipe", "pips", "pique", "pita", "pith", "pits", "pity", "pixy", "plan",
    "play", "plea", "pled", "plod", "plop", "plot", "plow", "ploy", "plug",
    "plum", "plus", "pock", "pods", "poem", "poet", "poke", "poky", "pole",
    "poll", "polo", "pols", "poly", "pomp", "pond", "pone", "pony", "poof",
    "pool", "poop", "poor", "pope", "pops", "pore", "pork", "porn", "port",
    "pose", "posh", "post", "posy", "pots", "pour", "pout", "pram", "pray",
    "prep", "prey", "prig", "prim", "prod", "prof", "prom", "prop", "pros",
    "prow", "pubs", "puck", "puds", "puff", "pugs", "puke", "pull", "pulp",
    "puma", "pump", "puns", "punt", "puny", "pupa", "pups", "pure", "purl",
    "purr", "push", "puss", "puts", "putt", "pyre",
    "quad", "quay", "quip", "quit", "quiz",
    "race", "rack", "racy", "rads", "raft", "rage", "rags", "raid", "rail",
    "rain", "rake", "ramp", "rams", "rang", "rank", "rant", "rape", "raps",
    "rapt", "rare", "rash", "rasp", "rate", "rats", "rave", "rays", "raze",
    "razz", "read", "real", "ream", "reap", "rear", "redo", "reds", "reed",
    "reef", "reek", "reel", "refs", "rein", "rely", "rend", "rent", "repo",
    "reps", "rest", "revs", "rhea", "ribs", "rice", "rich", "rick", "ride",
    "rids", "rife", "riff", "rift", "rigs", "rile", "rill", "rime", "rims",
    "rind", "ring", "rink", "riot", "ripe", "rips", "rise", "risk", "rite",
    "road", "roam", "roan", "roar", "robe", "robs", "rock", "rode", "rods",
    "roes", "roil", "role", "roll", "romp", "roms", "roof", "rook", "room",
    "root", "rope", "ropy", "rose", "rosy", "rote", "rots", "rout", "rove",
    "rows", "rube", "rubs", "ruby", "ruck", "rude", "rued", "rues", "ruff",
    "rugs", "ruin", "rule", "rump", "rums", "rune", "rung", "runs", "runt",
    "ruse", "rush", "rusk", "rust", "ruth", "ruts",
    "sack", "sacs", "safe", "saga", "sage", "sago", "sags", "said", "sail",
    "sake", "sale", "salt", "same", "sand", "sane", "sang", "sank", "saps",
    "sari", "sash", "sass", "sate", "save", "sawn", "saws", "says", "scab",
    "scad", "scam", "scan", "scar", "scat", "scot", "scow", "scud", "scum",
    "seal", "seam", "sear", "seas", "seat", "sect", "seed", "seek", "seem",
    "seen", "seep", "seer", "sees", "self", "sell", "semi", "send", "sent",
    "sept", "sera", "serf", "sets", "sewn", "sews", "sexy", "shad", "shag",
    "shah", "sham", "shat", "shaw", "shays", "shed", "shes", "shew", "shim",
    "shin", "ship", "shit", "shiv", "shod", "shoe", "shoo", "shop", "shot",
    "show", "shred", "shun", "shut", "sick", "side", "sift", "sigh", "sign",
    "silk", "sill", "silo", "silt", "sine", "sing", "sink", "sins", "sips",
    "sire", "sirs", "site", "sits", "size", "skew", "skid", "skim", "skin",
    "skip", "skis", "skit", "slab", "slag", "slam", "slap", "slat", "slaw",
    "slay", "sled", "slew", "slid", "slim", "slip", "slit", "slob", "sloe",
    "slog", "slop", "slot", "slow", "slue", "slug", "slum", "slur", "slut",
    "smog", "smug", "smut", "snag", "snap", "snip", "snit", "snob", "snot",
    "snow", "snub", "snug", "soak", "soap", "soar", "sobs", "sock", "soda",
    "sods", "sofa", "soft", "soil", "sold", "sole", "solo", "some", "song",
    "sons", "soon", "soot", "sops", "sore", "sort", "sots", "soul", "soup",
    "sour", "sown", "sows", "soya", "span", "spar", "spas", "spat", "spay",
    "spec", "sped", "spew", "spin", "spit", "spot", "spry", "spud", "spun",
    "spur", "stab", "stag", "star", "stat", "stay", "stem", "step", "stew",
    "stir", "stop", "stow", "stub", "stud", "stun", "subs", "such", "suck",
    "suds", "sued", "sues", "suet", "suit", "sulk", "sums", "sung", "sunk",
    "suns", "sups", "sure", "surf", "swab", "swag", "swam", "swan", "swap",
    "swat", "sway", "swig", "swim", "swob", "swum", "sync",
    "tabs", "tack", "taco", "tact", "tads", "tags", "tail", "take", "talc",
    "tale", "talk", "tall", "tame", "tamp", "tams", "tang", "tank", "tans",
    "tape", "taps", "tare", "tarn", "taro", "tarp", "tars", "tart", "task",
    "tats", "taut", "taxi", "teak", "teal", "team", "tear", "teas", "teat",
    "tech", "teds", "teed", "teem", "teen", "tees", "tell", "temp", "tend",
    "tens", "tent", "term", "tern", "test", "text", "than", "that", "thaw",
    "thee", "them", "then", "thew", "they", "thin", "this", "thou", "thro",
    "thru", "thud", "thug", "thus", "tick", "tics", "tide", "tidy", "tied",
    "tier", "ties", "tiff", "tike", "tile", "till", "tilt", "time", "tine",
    "ting", "tins", "tint", "tiny", "tips", "tire", "tits", "toad", "tock",
    "tods", "toed", "toes", "toff", "tofu", "toga", "togs", "toil", "toke",
    "told", "tole", "toll", "tomb", "tome", "toms", "tone", "tong", "tons",
    "tony", "took", "tool", "toot", "tope", "tops", "tore", "torn", "tors",
    "tort", "tory", "toss", "tost", "tote", "tots", "tour", "tout", "town",
    "tows", "toys", "tram", "trap", "tray", "tree", "trek", "trey", "trig",
    "trim", "trio", "trip", "trod", "trot", "trow", "troy", "true", "tsar",
    "tuba", "tube", "tubs", "tuck", "tuft", "tugs", "tuna", "tune", "tuns",
    "turf", "turk", "turn", "tush", "tusk", "tuts", "tutu", "twain", "twas",
    "twat", "twee", "twig", "twin", "twit", "twos", "tyke", "type", "typo",
    "tyre", "tyro",
    "ugly", "ukes", "ulna", "undo", "unit", "unto", "upon", "urea", "urge",
    "uric", "urns", "used", "user", "uses", "vain", "vale", "vamp", "vane",
    "vans", "vary", "vase", "vast", "vats", "veal", "veer", "veil", "vein",
    "veld", "vend", "vent", "verb", "very", "vest", "veto", "vets", "vial",
    "vibe", "vice", "vied", "vies", "view", "vile", "vine", "viol", "visa",
    "vise", "viva", "void", "vole", "volt", "vote", "vows",
    "wade", "wadi", "wads", "waft", "wage", "wags", "waif", "wail", "wait",
    "wake", "wale", "walk", "wall", "wand", "wane", "want", "ward", "ware",
    "warm", "warn", "warp", "wars", "wart", "wary", "wash", "wasp", "wast",
    "watt", "wave", "wavy", "waxy", "ways", "weak", "weal", "wean", "wear",
    "webs", "weds", "weed", "week", "weel", "ween", "weep", "weft", "weir",
    "weld", "well", "welt", "wend", "wens", "went", "wept", "were", "wert",
    "west", "wets", "wham", "what", "when", "whet", "whew", "whey", "whig",
    "whim", "whin", "whip", "whir", "whit", "whiz", "whoa", "whom", "whop",
    "whys", "wick", "wide", "wife", "wigs", "wild", "wile", "will", "wilt",
    "wily", "wimp", "wind", "wine", "wing", "wink", "wins", "winy", "wipe",
    "wire", "wiry", "wise", "wish", "wisp", "wist", "wits", "wive", "woad",
    "woes", "woke", "woks", "wolf", "womb", "wont", "wood", "woof", "wool",
    "woos", "word", "wore", "work", "worm", "worn", "wort", "wove", "wows",
    "wrap", "wren", "writ", "wuss",
    "xray", "yack", "yaks", "yams", "yang", "yank", "yaps", "yard", "yarn",
    "yawp", "yaws", "yeah", "year", "yeas", "yell", "yelp", "yens", "yeps",
    "yerk", "yes", "yews", "yids", "yins", "yips", "yobs", "yock", "yodh",
    "yoga", "yogi", "yoke", "yoks", "yolk", "yond", "yoni", "yore", "york",
    "your", "yous", "yowl", "yows", "yuan", "yuck", "yuks", "yule", "yups",
    "yurt",
    "zags", "zany", "zaps", "zeal", "zebu", "zeds", "zees", "zero", "zest",
    "zeta", "zigs", "zinc", "zing", "zips", "ziti", "zits", "zone", "zonk",
    "zoom", "zoos", "zori", "zouk",
    # 5+ letter common high-value words
    "about", "above", "actor", "acute", "admin", "adobe", "adopt", "adult",
    "agent", "agile", "aging", "agree", "ahead", "alarm", "album", "alert",
    "alien", "align", "alike", "alive", "allow", "alloy", "alone", "along",
    "alpha", "altar", "alter", "amber", "amend", "among", "angel", "anger",
    "angle", "angry", "anime", "ankle", "annex", "apart", "apple", "apply",
    "arena", "argue", "arise", "armor", "array", "arrow", "aside", "asset",
    "atlas", "audio", "audit", "auger", "avail", "avert", "avoid", "award",
    "aware", "awful",
    "bacon", "badge", "badly", "baker", "basic", "basis", "batch", "beach",
    "beard", "beast", "begin", "being", "belly", "below", "bench", "berry",
    "bible", "bingo", "biome", "birth", "black", "blade", "blame", "bland",
    "blank", "blast", "blaze", "bleak", "blend", "bless", "blind", "blink",
    "bliss", "block", "blond", "blood", "bloom", "blown", "blues", "bluff",
    "blunt", "blurt", "blush", "board", "boast", "bonus", "boost", "booth",
    "bound", "brain", "brake", "brand", "brass", "brave", "bread", "break",
    "breed", "bribe", "brick", "bride", "brief", "bring", "brink", "brisk",
    "broad", "broke", "brook", "brown", "brush", "buddy", "build", "built",
    "bulky", "bunch", "burst", "buyer",
    "cabin", "cable", "cache", "camel", "candy", "cargo", "carry", "carve",
    "catch", "cause", "cease", "chain", "chair", "chalk", "champ", "chant",
    "chaos", "charm", "chart", "chase", "cheap", "cheat", "check", "cheek",
    "cheer", "chess", "chest", "chief", "child", "chill", "china", "chirp",
    "choir", "choke", "chord", "chore", "chose", "chunk", "civic", "civil",
    "claim", "clamp", "clang", "clash", "clasp", "class", "clean", "clear",
    "clerk", "click", "cliff", "climb", "cling", "cloak", "clock", "clone",
    "close", "cloth", "cloud", "clown", "coach", "coast", "cobra", "cocoa",
    "colon", "color", "comet", "comic", "coral", "couch", "cough", "could",
    "count", "court", "cover", "crack", "craft", "crane", "crash", "crate",
    "crawl", "craze", "crazy", "cream", "creed", "creek", "creep", "crest",
    "crime", "crisp", "cross", "crowd", "crown", "crude", "cruel", "crush",
    "crust", "crypt", "cubic", "curry", "curse", "curve", "cyber", "cycle",
    "daily", "dairy", "dance", "datum", "dealt", "death", "debit", "debut",
    "decay", "decor", "decoy", "delay", "delta", "dense", "depot", "depth",
    "derby", "deter", "detox", "deuce", "devil", "diary", "digit", "diner",
    "dirty", "disco", "ditch", "diver", "dizzy", "dodge", "doing", "donor",
    "donut", "doubt", "dough", "draft", "drain", "drake", "drama", "drank",
    "drape", "drawl", "drawn", "dread", "dream", "dress", "dried", "drift",
    "drill", "drink", "drive", "drone", "drool", "droop", "drown", "drunk",
    "dryer", "dummy", "dunce", "dusty", "dutch", "dwarf", "dwell", "dying",
    "eager", "eagle", "early", "earth", "easel", "eaten", "ebony", "edict",
    "eight", "elbow", "elder", "elect", "elite", "elope", "elude", "email",
    "ember", "emoji", "empty", "enact", "ended", "enemy", "enjoy", "enter",
    "entry", "envoy", "epoch", "equal", "equip", "erase", "erect", "error",
    "erupt", "essay", "ether", "ethic", "evade", "event", "every", "evict",
    "exact", "excel", "exert", "exile", "exist", "extra",
    "fable", "facet", "fairy", "faith", "false", "fancy", "farce", "fatal",
    "fatty", "fault", "fauna", "favor", "feast", "fence", "ferry", "fetal",
    "fetch", "fever", "fiber", "field", "fiend", "fifth", "fifty", "fight",
    "final", "finch", "first", "fixed", "fixer", "fjord", "flack", "flair",
    "flake", "flame", "flank", "flare", "flash", "flask", "flesh", "flick",
    "fling", "flint", "float", "flock", "flood", "floor", "flora", "floss",
    "flour", "fluid", "fluke", "flung", "flush", "flute", "focal", "focus",
    "foggy", "force", "forge", "forgo", "forth", "forty", "forum", "found",
    "foyer", "frail", "frame", "frank", "fraud", "freak", "fresh", "fried",
    "frill", "frisk", "front", "frost", "frown", "froze", "fruit", "fully",
    "fungi", "funny", "furry", "fussy", "fuzzy",
    "gamma", "gauge", "gavel", "gecko", "genre", "ghost", "giant", "giddy",
    "given", "giver", "glade", "gland", "glare", "glass", "glaze", "gleam",
    "glean", "glide", "glint", "gloat", "globe", "gloom", "glory", "gloss",
    "glove", "glyph", "gnome", "going", "golem", "goner", "goose", "gorge",
    "gouge", "grace", "grade", "graft", "grain", "grand", "grant", "grape",
    "graph", "grasp", "grass", "grate", "grave", "gravy", "graze", "great",
    "greed", "green", "greet", "grief", "grill", "grime", "grind", "gripe",
    "groan", "groin", "groom", "grope", "gross", "group", "grout", "grove",
    "growl", "grown", "gruel", "gruff", "grunt", "guard", "guava", "guess",
    "guest", "guide", "guild", "guilt", "guise", "gulch", "gully", "gummy",
    "guppy", "gusto", "gusty",
    "habit", "hairy", "halve", "handy", "happy", "hardy", "harem", "harsh",
    "haste", "hasty", "hatch", "hater", "haunt", "haven", "havoc", "hazel",
    "heady", "heard", "heart", "heath", "heavy", "hedge", "hefty", "heist",
    "helix", "hello", "hence", "heron", "hilly", "hinge", "hippo", "hitch",
    "hoard", "hobby", "hoist", "holly", "homer", "honey", "honor", "horde",
    "horny", "horse", "hotel", "hound", "house", "hover", "howdy", "human",
    "humid", "humor", "hunch", "hurry", "husky", "hydra", "hyena", "hyper",
    "icicle", "icing", "ideal", "idiom", "idiot", "idler", "igloo", "image",
    "imbue", "impel", "imply", "inane", "index", "inept", "inert", "infer",
    "ingot", "inlay", "inner", "input", "inter", "intro", "ionic", "irate",
    "irony", "islet", "issue", "ivory",
    "jaunt", "jazzy", "jelly", "jerky", "jetty", "jewel", "jiffy", "joint",
    "joker", "jolly", "joust", "judge", "juice", "juicy", "jumbo", "jumpy",
    "junta", "juror",
    "karma", "kayak", "kebab", "khaki", "kinky", "kiosk", "kitty", "knack",
    "knead", "kneel", "knelt", "knife", "knock", "knoll", "known", "koala",
    "krill",
    "label", "labor", "laden", "ladle", "lager", "lance", "lanky", "lapel",
    "lapse", "large", "larva", "laser", "lasso", "latch", "later", "lathe",
    "latte", "laugh", "layer", "leach", "leafy", "leaky", "leapt", "learn",
    "lease", "leash", "least", "leave", "ledge", "leech", "leery", "lefty",
    "legal", "lemon", "lemur", "leper", "level", "lever", "libel", "light",
    "liken", "lilac", "limbo", "limit", "linen", "liner", "lingo", "links",
    "lipid", "liter", "lithe", "liver", "livid", "llama", "loath", "lobby",
    "local", "locus", "lodge", "lofty", "logic", "login", "loopy", "loose",
    "lorry", "loser", "louse", "lousy", "lover", "lower", "lowly", "loyal",
    "lucid", "lucky", "lumen", "lumpy", "lunar", "lunch", "lunge", "lupus",
    "lurch", "lurid", "lusty", "lying", "lymph", "lyric",
    "macaw", "macho", "macro", "madam", "madly", "mafia", "magic", "magma",
    "maize", "major", "maker", "mambo", "mamma", "manga", "mange", "mango",
    "mania", "manic", "manor", "maple", "march", "marry", "marsh", "mason",
    "match", "matey", "mauve", "maxim", "maybe", "mayor", "mealy", "meant",
    "meaty", "mecca", "medal", "media", "medic", "melee", "melon", "mercy",
    "merge", "merit", "merry", "metal", "meter", "metro", "micro", "midge",
    "midst", "might", "milky", "mimic", "mince", "miner", "minor", "minty",
    "minus", "mirth", "miser", "missy", "mocha", "modal", "model", "modem",
    "mogul", "moist", "molar", "moldy", "money", "month", "moody", "moose",
    "moral", "moron", "morph", "mossy", "motel", "motif", "motor", "motto",
    "mound", "mount", "mourn", "mouse", "mouth", "mover", "movie", "mower",
    "mucky", "mucus", "muddy", "mulch", "mummy", "munch", "mural", "murky",
    "mushy", "music", "musky", "musty", "myrrh",
    "nadir", "naive", "nanny", "nasal", "nasty", "natal", "naval", "navel",
    "needy", "neigh", "nerdy", "nerve", "never", "newer", "newly", "nexus",
    "niche", "niece", "night", "ninja", "ninny", "ninth", "noble", "nobly",
    "noise", "noisy", "nomad", "noose", "north", "nosey", "notch", "novel",
    "nudge", "nurse", "nutty", "nylon", "nymph",
    "oaken", "oasis", "occur", "ocean", "octal", "octet", "odder", "oddly",
    "offal", "offer", "often", "olden", "older", "olive", "omega", "onion",
    "onset", "opera", "opine", "opium", "optic", "orbit", "order", "organ",
    "other", "otter", "ought", "ounce", "outdo", "outer", "outgo", "ovary",
    "ovate", "overt", "ovine", "ovoid", "owing", "owner", "oxide", "ozone",
    "paddy", "pagan", "paint", "paler", "palsy", "panda", "panel", "panic",
    "pansy", "papal", "paper", "parer", "parka", "parry", "parse", "party",
    "pasta", "paste", "pasty", "patch", "patio", "patsy", "patty", "pause",
    "payee", "payer", "peace", "peach", "pearl", "pecan", "pedal", "penal",
    "pence", "penne", "penny", "perch", "peril", "perky", "pesky", "pesto",
    "petal", "petty", "phase", "phone", "phony", "photo", "piano", "picky",
    "piece", "piety", "piggy", "pilot", "pinch", "piney", "pinky", "pinto",
    "piper", "pique", "pitch", "pithy", "pivot", "pixel", "pixie", "pizza",
    "place", "plaid", "plain", "plait", "plane", "plank", "plant", "plate",
    "plaza", "plead", "pleat", "plied", "plier", "pluck", "plumb", "plume",
    "plump", "plunk", "plush", "poesy", "point", "poise", "poker", "polar",
    "polka", "polyp", "pooch", "poppy", "porch", "poser", "posit", "posse",
    "pouch", "pound", "pouty", "power", "prank", "prawn", "preen", "press",
    "price", "prick", "pride", "pried", "prime", "primo", "print", "prior",
    "prism", "privy", "prize", "probe", "prone", "prong", "proof", "prose",
    "proud", "prove", "prowl", "proxy", "prude", "prune", "psalm", "pubic",
    "pudgy", "puffy", "pulpy", "pulse", "punch", "pupal", "pupil", "puppy",
    "puree", "purer", "purge", "purse", "pushy", "putty", "pygmy",
    "quack", "quail", "quake", "qualm", "quark", "quart", "quash", "quasi",
    "queen", "queer", "quell", "query", "quest", "queue", "quick", "quiet",
    "quill", "quilt", "quirk", "quite", "quota", "quote", "quoth",
    "rabbi", "rabid", "racer", "radar", "radii", "radio", "rainy", "raise",
    "rajah", "rally", "ralph", "ramen", "ranch", "randy", "range", "rapid",
    "rarer", "raspy", "ratio", "ratty", "raven", "rayon", "razor", "reach",
    "react", "ready", "realm", "rearm", "rebar", "rebel", "rebus", "rebut",
    "recap", "recur", "recut", "reedy", "refer", "refit", "regal", "rehab",
    "reign", "relax", "relay", "relic", "remit", "renal", "renew", "repay",
    "repel", "reply", "rerun", "reset", "resin", "retch", "retro", "retry",
    "reuse", "revel", "revue", "rhino", "rhyme", "rider", "ridge", "rifle",
    "right", "rigid", "rigor", "rinse", "ripen", "riper", "risen", "riser",
    "risky", "rival", "river", "rivet", "roach", "roast", "robin", "robot",
    "rocky", "rodeo", "roger", "rogue", "roomy", "roost", "rotor", "rouge",
    "rough", "round", "rouse", "route", "rover", "rowdy", "rower", "royal",
    "ruddy", "ruder", "rugby", "ruler", "rumba", "rumor", "rupee", "rural",
    "rusty",
    "sadly", "safer", "saint", "salad", "sally", "salon", "salsa", "salty",
    "salve", "salvo", "sandy", "saner", "sappy", "sassy", "satin", "satyr",
    "sauce", "saucy", "sauna", "saute", "savor", "savoy", "savvy", "scald",
    "scale", "scalp", "scaly", "scamp", "scant", "scare", "scarf", "scary",
    "scene", "scent", "scion", "scoff", "scold", "scone", "scoop", "scope",
    "score", "scorn", "scour", "scout", "scowl", "scram", "scrap", "scree",
    "screw", "scrub", "scrum", "scuba", "sedan", "seedy", "segue", "seize",
    "semen", "sense", "sepia", "serif", "serum", "serve", "setup", "seven",
    "sever", "sewer", "shack", "shade", "shady", "shaft", "shake", "shaky",
    "shale", "shall", "shalt", "shame", "shank", "shape", "shard", "share",
    "shark", "sharp", "shave", "shawl", "shear", "sheen", "sheep", "sheer",
    "sheet", "sheik", "shelf", "shell", "shied", "shift", "shine", "shiny",
    "shire", "shirk", "shirt", "shoal", "shock", "shone", "shook", "shoot",
    "shore", "shorn", "short", "shout", "shove", "shown", "showy", "shrew",
    "shrub", "shrug", "shuck", "shunt", "shush", "shyly", "siege", "sieve",
    "sight", "sigma", "silky", "silly", "since", "sinew", "singe", "siren",
    "sissy", "sixth", "sixty", "skate", "skier", "skiff", "skill", "skimp",
    "skirt", "skulk", "skull", "skunk", "slack", "slain", "slang", "slant",
    "slash", "slate", "slave", "sleek", "sleep", "sleet", "slept", "slice",
    "slick", "slide", "slime", "slimy", "sling", "slink", "sloop", "slope",
    "slosh", "sloth", "slump", "slung", "slunk", "slurp", "slush", "slyly",
    "smack", "small", "smart", "smash", "smear", "smell", "smelt", "smile",
    "smirk", "smite", "smith", "smock", "smoke", "smoky", "smote", "snack",
    "snail", "snake", "snaky", "snare", "snarl", "sneak", "sneer", "snide",
    "sniff", "snipe", "snoop", "snore", "snort", "snout", "snowy", "snuck",
    "snuff", "soapy", "sober", "soggy", "solar", "solid", "solve", "sonar",
    "sonic", "sooth", "sooty", "sorry", "sound", "south", "sower", "space",
    "spade", "spank", "spare", "spark", "spasm", "spawn", "speak", "spear",
    "speck", "speed", "spell", "spelt", "spend", "spent", "sperm", "spice",
    "spicy", "spied", "spiel", "spike", "spiky", "spill", "spilt", "spine",
    "spiny", "spire", "spite", "splat", "split", "spoil", "spoke", "spoof",
    "spook", "spool", "spoon", "spore", "sport", "spout", "spray", "spree",
    "sprig", "spunk", "spurn", "spurt", "squad", "squat", "squib", "stack",
    "staff", "stage", "staid", "stain", "stair", "stake", "stale", "stalk",
    "stall", "stamp", "stand", "stank", "stare", "stark", "start", "stash",
    "state", "stave", "stead", "steak", "steal", "steam", "steed", "steel",
    "steep", "steer", "stein", "stern", "stick", "stiff", "still", "stilt",
    "sting", "stink", "stint", "stock", "stoic", "stoke", "stole", "stomp",
    "stone", "stony", "stood", "stool", "stoop", "store", "stork", "storm",
    "story", "stout", "stove", "strap", "straw", "stray", "strip", "strut",
    "stuck", "study", "stuff", "stump", "stung", "stunk", "stunt", "style",
    "suave", "sugar", "suing", "suite", "sulky", "sully", "sumac", "sunny",
    "super", "surer", "surge", "surly", "sushi", "swami", "swamp", "swarm",
    "swash", "swath", "swear", "sweat", "sweep", "sweet", "swell", "swept",
    "swift", "swill", "swine", "swing", "swirl", "swish", "swoon", "swoop",
    "sword", "swore", "sworn", "swung", "synod", "syrup",
    "tabby", "table", "taboo", "tacit", "tacky", "taffy", "taint", "taken",
    "taker", "tally", "talon", "tamer", "tango", "tangy", "taper", "tapir",
    "tardy", "tarot", "taste", "tasty", "tatty", "taunt", "tawny", "teach",
    "teary", "tease", "teddy", "teeth", "tempo", "tenet", "tenor", "tense",
    "tenth", "tepee", "tepid", "terra", "terse", "testy", "thank", "theft",
    "their", "theme", "there", "these", "theta", "thick", "thief", "thigh",
    "thing", "think", "third", "thong", "thorn", "those", "three", "threw",
    "throb", "throw", "thrum", "thumb", "thump", "thyme", "tiara", "tibia",
    "tidal", "tiger", "tight", "tilde", "timer", "timid", "tipsy", "titan",
    "tithe", "title", "toast", "today", "toddy", "token", "tonal", "tonga",
    "tonic", "tooth", "topaz", "topic", "torch", "torso", "torus", "total",
    "totem", "touch", "tough", "towel", "tower", "toxic", "toxin", "trace",
    "track", "tract", "trade", "trail", "train", "trait", "tramp", "trash",
    "trawl", "tread", "treat", "trend", "triad", "trial", "tribe", "trice",
    "trick", "tried", "tripe", "trite", "troll", "troop", "trope", "trout",
    "trove", "truce", "truck", "truer", "truly", "trump", "trunk", "truss",
    "trust", "truth", "tryst", "tubal", "tuber", "tulip", "tulle", "tumor",
    "tunic", "turbo", "tutor", "twang", "tweak", "tweed", "tweet", "twice",
    "twine", "twirl", "twist", "twixt", "tying",
    "udder", "ulcer", "ultra", "umbra", "uncle", "uncut", "under", "undid",
    "undue", "unfed", "unfit", "unify", "union", "unite", "unity", "unlit",
    "unmet", "unset", "untie", "until", "unwed", "unzip", "upper", "upset",
    "urban", "urine", "usage", "usher", "using", "usual", "usurp", "utile",
    "utter",
    "vague", "valet", "valid", "valor", "value", "valve", "vapid", "vapor",
    "vault", "vaunt", "vegan", "venom", "venue", "verge", "verse", "verso",
    "verve", "vicar", "video", "vigil", "vigor", "villa", "vinyl", "viola",
    "viper", "viral", "virus", "visit", "visor", "vista", "vital", "vivid",
    "vixen", "vocal", "vodka", "vogue", "voice", "voila", "vomit", "voter",
    "vouch", "vowel", "vying",
    "wacky", "wafer", "wager", "wagon", "waist", "waive", "waltz", "warty",
    "waste", "watch", "water", "waver", "waxen", "weary", "weave", "wedge",
    "weedy", "weigh", "weird", "welch", "welsh", "wench", "whack", "whale",
    "wharf", "wheat", "wheel", "whelp", "where", "which", "whiff", "while",
    "whine", "whiny", "whirl", "whisk", "white", "whole", "whoop", "whose",
    "widen", "wider", "widow", "width", "wield", "wight", "willy", "wimpy",
    "wince", "winch", "windy", "wiser", "wispy", "witch", "witty", "woken",
    "woman", "women", "woody", "wooer", "wooly", "woozy", "wordy", "world",
    "worry", "worse", "worst", "worth", "would", "wound", "woven", "wrack",
    "wrath", "wreak", "wreck", "wrest", "wring", "wrist", "write", "wrong",
    "wrote", "wrung", "wryly",
    "yacht", "yearn", "yeast", "yield", "young", "youth",
    "zebra", "zesty", "zonal",
})

def is_worthy_expiring_domain(dom: str) -> bool:
    """严格过滤临期捡漏池：仅保留短域名、有意义单词/双词根组合、或极品豹子/顺子/回文"""
    slug = (dom or "").strip().lower().split(".")[0]
    if not slug:
        return False
    if len(slug) <= 4:
        return True
    f = analyze_domain_features(dom)
    if f.get("max_repeat", 0) >= 4 or f.get("max_seq", 0) >= 4 or (f.get("is_palindrome") and f.get("is_clean")):
        return True
    if not slug.isalpha():
        return False
    if slug in GOLDEN_EXPIRING_WORDS:
        return True
    if any(slug[:k] in GOLDEN_EXPIRING_WORDS and slug[k:] in GOLDEN_EXPIRING_WORDS for k in range(2, len(slug) - 1)):
        return True
    if len(slug) >= 5 and len(slug[:-1]) >= 4 and slug[:-1] in GOLDEN_EXPIRING_WORDS and slug[-1] in ("x", "s"):
        return True
    return False

EXPIRING_LOCK = threading.Lock()
EXPIRING_RECHECK_STATE = {
    "is_running": False,
    "total": 0,
    "checked": 0,
    "released_count": 0,
    "last_run_at": None,
    "last_msg": ""
}

def get_feishu_config():
    with get_db() as conn:
        cur = conn.cursor()
        cur.execute("SELECT key, value FROM system_config WHERE key IN ('feishu_webhook', 'feishu_enabled');")
        rows = {r["key"]: r["value"] for r in cur.fetchall()}
    webhook = (rows.get("feishu_webhook") or os.environ.get("FEISHU_WEBHOOK") or "").strip()
    enabled = rows.get("feishu_enabled", "1") == "1"
    return webhook, enabled

def save_feishu_config(webhook: str = None, enabled: bool = None):
    with DB_LOCK:
        with get_db() as conn:
            if webhook is not None:
                conn.execute("""
                INSERT INTO system_config (key, value, updated_at) VALUES ('feishu_webhook', ?, CURRENT_TIMESTAMP)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP;
                """, (webhook.strip(),))
            if enabled is not None:
                conn.execute("""
                INSERT INTO system_config (key, value, updated_at) VALUES ('feishu_enabled', ?, CURRENT_TIMESTAMP)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP;
                """, ("1" if enabled else "0",))
            conn.commit()

def send_feishu_card(title: str, md_content: str, template_color: str = "blue", force_webhook: str = None):
    webhook, enabled = get_feishu_config()
    target_hook = (force_webhook or webhook or "").strip()
    if not target_hook:
        return False, "未配置飞书 Webhook"
    if force_webhook is None and not enabled:
        return False, "飞书通知已关闭"
    payload = {
        "msg_type": "interactive",
        "card": {
            "header": {
                "title": {"tag": "plain_text", "content": title},
                "template": template_color
            },
            "elements": [
                {"tag": "markdown", "content": md_content}
            ]
        }
    }
    try:
        req = urllib.request.Request(
            target_hook,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json; charset=utf-8"}
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            res = json.loads(resp.read().decode("utf-8"))
            if res.get("code", 0) == 0 or res.get("StatusCode", 0) == 0:
                return True, "发送成功"
            return False, f"飞书返回异常: {res}"
    except Exception as e:
        sys.stderr.write(f"[{get_beijing_time_str()}] [Feishu] 推送失败: {e}\n")
        return False, str(e)

def run_expiring_recheck(force_all: bool = False, trigger: str = "auto"):
    """复验临期捡漏池中的 pendingDelete / redemptionPeriod 域名，发现释放则入库并推飞书"""
    with EXPIRING_LOCK:
        if EXPIRING_RECHECK_STATE["is_running"]:
            return False, "临期捡漏复验正在运行中"
        EXPIRING_RECHECK_STATE["is_running"] = True

    def _worker():
        try:
            with get_db() as conn:
                cur = conn.cursor()
                if force_all:
                    cur.execute("""
                    SELECT domain, mode, epp_status, expires_at FROM expiring_domains
                    WHERE epp_status IN ('pendingDelete', 'redemptionPeriod')
                    ORDER BY CASE epp_status WHEN 'pendingDelete' THEN 0 ELSE 1 END, updated_at DESC
                    LIMIT 3000;
                    """)
                else:
                    cur.execute("""
                    SELECT domain, mode, epp_status, expires_at FROM expiring_domains
                    WHERE (epp_status = 'pendingDelete')
                       OR (epp_status = 'redemptionPeriod' AND (last_checked IS NULL OR last_checked <= datetime('now', '-20 hours')))
                    ORDER BY CASE epp_status WHEN 'pendingDelete' THEN 0 ELSE 1 END, updated_at DESC
                    LIMIT 2000;
                    """)
                targets = [dict(r) for r in cur.fetchall()]

            EXPIRING_RECHECK_STATE.update({
                "total": len(targets),
                "checked": 0,
                "released_count": 0,
                "last_run_at": get_beijing_time_str(),
                "last_msg": f"正在复验 {len(targets)} 个临期域名..."
            })

            if not targets:
                EXPIRING_RECHECK_STATE["last_msg"] = "暂无待复验的临期域名"
                return

            newly_released = []
            promoted_pd = []
            renewed_drop = []

            for item in targets:
                dom = item["domain"]
                old_status = item["epp_status"]
                try:
                    info = inspect_domain_rdap(dom)
                    is_avail = bool(info.get("available"))
                    rdap = info.get("rdap") or {}
                    statuses = [str(s).lower().replace(" ", "") for s in (rdap.get("statuses") or [])]
                    exp_at = rdap.get("expires_at") or item.get("expires_at") or ""

                    if is_avail:
                        newly_released.append((dom, item.get("mode") or derive_domain_mode(dom), old_status))
                        EXPIRING_RECHECK_STATE["released_count"] += 1
                    elif "pendingdelete" in statuses:
                        if old_status != "pendingDelete":
                            promoted_pd.append(dom)
                        with DB_LOCK:
                            with get_db() as conn:
                                conn.execute("""
                                UPDATE expiring_domains SET epp_status = 'pendingDelete', expires_at = COALESCE(NULLIF(?, ''), expires_at),
                                last_checked = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE domain = ?;
                                """, (exp_at, dom))
                                conn.commit()
                    elif "redemptionperiod" in statuses:
                        with DB_LOCK:
                            with get_db() as conn:
                                conn.execute("""
                                UPDATE expiring_domains SET epp_status = 'redemptionPeriod', expires_at = COALESCE(NULLIF(?, ''), expires_at),
                                last_checked = CURRENT_TIMESTAMP WHERE domain = ?;
                                """, (exp_at, dom))
                                conn.commit()
                    else:
                        # 已续费或不再处于待删/赎回期
                        renewed_drop.append(dom)
                except Exception:
                    pass
                EXPIRING_RECHECK_STATE["checked"] += 1
                time.sleep(0.08)

            # 将已释放可注册的域名自动入库并标星
            if newly_released:
                with DB_LOCK:
                    with get_db() as conn:
                        for dom, d_mode, old_st in newly_released:
                            feats = analyze_domain_features(dom)
                            reason_str = f"⏳ 捡漏释放 (原{old_st})"
                            conn.execute("""
                            INSERT INTO domains (
                                domain, mode, node_id, status, is_starred, reason,
                                max_repeat, max_seq, max_seq_asc, max_seq_desc,
                                is_palindrome, patterns, is_pronounceable, has_vowel, is_clean,
                                created_at, updated_at
                            ) VALUES (?, ?, 'expiring-radar', 'available', 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                            ON CONFLICT(domain) DO UPDATE SET
                                status = 'available', is_starred = 1, reason = excluded.reason, updated_at = CURRENT_TIMESTAMP;
                            """, (
                                dom, d_mode, reason_str,
                                feats["max_repeat"], feats["max_seq"], feats["max_seq_asc"], feats["max_seq_desc"],
                                feats["is_palindrome"], feats["patterns"], feats["is_pronounceable"], feats["has_vowel"], feats["is_clean"]
                            ))
                            conn.execute("UPDATE expiring_domains SET epp_status = 'released', last_checked = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE domain = ?;", (dom,))
                            if MEM_INDEX is not None and MEM_INDEX.ready:
                                MEM_INDEX.upsert_domain(dom, d_mode, "available", 1, feats)
                        conn.commit()
                mark_stats_dirty()

            if renewed_drop:
                with DB_LOCK:
                    with get_db() as conn:
                        ph = ",".join("?" for _ in renewed_drop)
                        conn.execute(f"DELETE FROM expiring_domains WHERE domain IN ({ph});", renewed_drop)
                        conn.commit()

            # 统计剩余池规模并按需发送飞书通知
            with get_db() as conn:
                cur = conn.cursor()
                cur.execute("SELECT COUNT(*) FROM expiring_domains WHERE epp_status = 'pendingDelete';")
                pd_cnt = cur.fetchone()[0]
                cur.execute("SELECT COUNT(*) FROM expiring_domains WHERE epp_status = 'redemptionPeriod';")
                rp_cnt = cur.fetchone()[0]

            if newly_released:
                dom_lines = "\n".join(f"- **{d}** (`{m}` · 原 {st})" for d, m, st in newly_released[:30])
                more_tip = f"\n> 另有 {len(newly_released) - 30} 个已自动入库并标星，请在控制台查看。" if len(newly_released) > 30 else ""
                send_feishu_card(
                    f"🎯 域名捡漏成功！共 {len(newly_released)} 个已释放可注册",
                    f"以下临期域名刚刚掉落为 **404 可注册**（已自动收入资产库并标星 ⭐）：\n\n{dom_lines}{more_tip}\n\n当前捡漏池剩余：待删 `{pd_cnt}` 个 / 赎回 `{rp_cnt}` 个",
                    template_color="green"
                )
            elif trigger == "auto" and (promoted_pd or pd_cnt > 0):
                pd_preview = ""
                if promoted_pd:
                    pd_preview = "\n**🆕 新进入 5 天待删期**：\n" + "\n".join(f"- `{d}`" for d in promoted_pd[:15])
                send_feishu_card(
                    f"⏳ 域名捡漏每日巡检日报",
                    f"本次共复验 `{len(targets)}` 个临期域名：\n- 🔥 待删除 (`pendingDelete`, 5天内掉落)：**{pd_cnt}** 个\n- ⏳ 赎回期 (`redemptionPeriod`)：**{rp_cnt}** 个{pd_preview}",
                    template_color="wathet"
                )

            EXPIRING_RECHECK_STATE["last_msg"] = f"复验完成：检查 {len(targets)} 个，释放 {len(newly_released)} 个，转待删 {len(promoted_pd)} 个"
        except Exception as e:
            EXPIRING_RECHECK_STATE["last_msg"] = f"复验异常: {e}"
        finally:
            EXPIRING_RECHECK_STATE["is_running"] = False

    threading.Thread(target=_worker, daemon=True).start()
    return True, "已启动临期捡漏池复验"

def start_expiring_watcher_worker():
    """后台每日定时巡检捡漏池 (北京时间每天 09:05 与 21:05 自动执行一轮)"""
    def _loop():
        last_slot = ""
        while True:
            time.sleep(60)
            try:
                bj_now = datetime.now(timezone(timedelta(hours=8)))
                slot = f"{bj_now.strftime('%Y-%m-%d')}_{bj_now.hour}"
                if bj_now.hour in (9, 21) and bj_now.minute >= 5 and slot != last_slot:
                    last_slot = slot
                    run_expiring_recheck(force_all=False, trigger="auto")
            except Exception:
                pass
    threading.Thread(target=_loop, daemon=True).start()

start_expiring_watcher_worker()

def build_domain_filters(params):
    mode = params.get("mode", [""])[0]
    status = params.get("status", ["available"])[0]
    raw_search = params.get("q", [""])[0].strip()
    search_mode = params.get("search_mode", ["auto"])[0].strip().lower()
    has_vowel = params.get("has_vowel", ["0"])[0] == "1"
    exclude_rare = params.get("exclude_rare", ["0"])[0] == "1"
    prefix = params.get("prefix", [""])[0].strip().lower()
    suffix = params.get("suffix", [""])[0].strip().lower()
    exclude_chars = params.get("exclude_chars", [""])[0].strip()

    # 若启用了高选择性雷达特征条件 (连字/顺子/形态)，用 +mode 防止 SQLite 误走千万行 mode 索引
    _r_cnt = params.get("repeat_count", [""])[0].strip()
    _s_cnt = params.get("seq_count", [""])[0].strip()
    _pat = params.get("pattern", [""])[0].strip().lower()
    has_selective_radar = (
        (_r_cnt.isdigit() and int(_r_cnt) >= 2) or
        (_s_cnt.isdigit() and int(_s_cnt) >= 2) or
        bool(_pat)
    )
    mode_col = "+mode" if has_selective_radar else "mode"

    where_clauses = []
    bind_params = []

    # 1. 收藏过滤与基础状态
    only_starred = params.get("starred", ["0"])[0] in ("1", "true") or status == "starred"
    if only_starred:
        where_clauses.append("is_starred = 1")
    elif status != "all":
        where_clauses.append("status = ?")
        bind_params.append(status)

    # 2. 字符位数与字符组成联合维度优化 (直接映射到标准 mode 联合索引，杜绝千万行全表扫描与字符串计算)
    raw_lengths = params.get("lengths", []) + params.get("length", [])
    selected_lengths = []
    for item in raw_lengths:
        for part in str(item).split(","):
            part = part.strip()
            if part.isdigit():
                selected_lengths.append(int(part))
    selected_lengths = sorted(list(set(selected_lengths)))

    has_new_char_param = "letters" in params or "digits" in params or "hyphen" in params
    if has_new_char_param:
        chk_letter = params.get("letters", ["0"])[0] in ("1", "true")
        chk_digit = params.get("digits", ["0"])[0] in ("1", "true")
        chk_hyphen = params.get("hyphen", ["0"])[0] in ("1", "true")
    else:
        char_type_param = params.get("char_type", [""])[0].strip()
        leg_hyphen = params.get("has_hyphen", [""])[0].strip()
        chk_letter = char_type_param in ("letter", "mix")
        chk_digit = char_type_param in ("num", "mix")
        chk_hyphen = leg_hyphen == "1"

    all_or_none = (chk_letter and chk_digit and chk_hyphen) or (not chk_letter and not chk_digit and not chk_hyphen)

    if selected_lengths or not all_or_none:
        c_modes = resolve_candidate_modes(selected_lengths, chk_letter, chk_digit, chk_hyphen)
        if c_modes:
            placeholders = ",".join("?" for _ in c_modes)
            where_clauses.append(f"{mode_col} IN ({placeholders})")
            bind_params.extend(c_modes)

        # 双重硬核防护：针对域名主体(去除后缀)追加字符硬过滤，杜绝任何历史遗留错位数据
        slug_expr = "CASE WHEN INSTR(domains.domain, '.') > 0 THEN SUBSTR(domains.domain, 1, INSTR(domains.domain, '.') - 1) ELSE domains.domain END"
        if chk_letter and chk_digit:
            where_clauses.append(f"{slug_expr} GLOB '*[0-9]*'")
            where_clauses.append(f"{slug_expr} GLOB '*[a-zA-Z]*'")
        elif not chk_digit and (chk_letter or chk_hyphen):
            where_clauses.append(f"{slug_expr} NOT GLOB '*[0-9]*'")
        elif not chk_letter and (chk_digit or chk_hyphen):
            where_clauses.append(f"{slug_expr} NOT GLOB '*[a-zA-Z]*'")

        if not chk_hyphen:
            where_clauses.append(f"{slug_expr} NOT GLOB '*-*'")
        elif not chk_letter and not chk_digit:
            where_clauses.append(f"{slug_expr} GLOB '*-*'")
    elif mode and mode != "all":
        where_clauses.append(f"{mode_col} = ?")
        bind_params.append(mode)

    # 4. 关键字 (普通全文检索 / 智能定向模板掩码匹配) 及前后缀
    if raw_search:
        is_quoted = (raw_search.startswith('"') and raw_search.endswith('"')) or (raw_search.startswith("'") and raw_search.endswith("'"))
        if is_quoted:
            search_str = raw_search[1:-1].strip().lower()
            use_template = False
        elif search_mode == "template":
            search_str = raw_search
            use_template = True
        elif search_mode == "literal":
            search_str = raw_search.lower()
            use_template = False
        else: # auto
            use_template = is_template_pattern(raw_search)
            search_str = raw_search

        if use_template:
            try:
                t_info = compile_template_for_search(search_str)
                # 1. 模式候选下推 (若用户未手动强选长度/字符类型)
                if t_info["candidate_modes"] and not selected_lengths and all_or_none:
                    placeholders = ",".join("?" for _ in t_info["candidate_modes"])
                    where_clauses.append(f"{mode_col} IN ({placeholders})")
                    bind_params.extend(t_info["candidate_modes"])
                # 2. FTS5 字面量极速预过滤 (若提取到固定字面量子串如 888, vip)
                if t_info["fts_literals"]:
                    for lit in t_info["fts_literals"]:
                        where_clauses.append("domains.rowid IN (SELECT rowid FROM domains_fts WHERE domain LIKE ?)")
                        bind_params.append(f"%{lit}%")
                # 2.5 C 语言原生 GLOB 预过滤 (比 Python REGEXP 快数十倍)
                if t_info.get("glob"):
                    where_clauses.append("domains.domain GLOB ?")
                    bind_params.append(t_info["glob"])
                # 3. 正则表达式精准命中
                where_clauses.append("domain REGEXP ?")
                bind_params.append(t_info["regex"])
            except Exception:
                # 语法异常时降级为普通包含模糊检索
                where_clauses.append("domains.rowid IN (SELECT rowid FROM domains_fts WHERE domain LIKE ?)")
                bind_params.append(f"%{search_str.lower()}%")
        else:
            if search_str:
                where_clauses.append("domains.rowid IN (SELECT rowid FROM domains_fts WHERE domain LIKE ?)")
                bind_params.append(f"%{search_str}%")

    if prefix:
        where_clauses.append("domains.rowid IN (SELECT rowid FROM domains_fts WHERE domain LIKE ?)")
        bind_params.append(f"{prefix}%")

    if suffix:
        where_clauses.append("domains.rowid IN (SELECT rowid FROM domains_fts WHERE domain LIKE ?)")
        bind_params.append(f"%{suffix}.%")

    tld = params.get("tld", [""])[0].strip().lower()
    if tld in ("com", "net"):
        where_clauses.append("domains.domain LIKE ?")
        bind_params.append(f"%.{tld}")

    # 4.5 排除特定字符 (如: 排除 4、排除 4,7、排除 0,4 等，基于前缀 SLD 过滤)
    raw_exclude_chars = params.get("exclude_chars", [""])[0].strip()
    if raw_exclude_chars:
        glob_pat = build_exclude_glob_pattern(raw_exclude_chars)
        if glob_pat:
            slug_expr = "CASE WHEN INSTR(domains.domain, '.') > 0 THEN SUBSTR(domains.domain, 1, INSTR(domains.domain, '.') - 1) ELSE domains.domain END"
            where_clauses.append(f"{slug_expr} NOT GLOB ?")
            bind_params.append(glob_pat)

    # 5. 淘金规则：包含元音 / 剔除生僻声母 (利用预计算索引快速过滤)
    if has_vowel:
        where_clauses.append("has_vowel = 1")
    if exclude_rare:
        where_clauses.append("is_clean = 1")

    # 6. 靓号规则：连字 (豹子/叠字 N 连字，例如选 3 匹配 aaa, 888 等，直接命中 B-Tree 索引)
    repeat_count = params.get("repeat_count", [""])[0].strip()
    if repeat_count.isdigit() and int(repeat_count) >= 2:
        where_clauses.append("max_repeat >= ?")
        bind_params.append(int(repeat_count))

    # 7. 靓号规则：连号 (顺子 N 连号，支持正序/倒序/双向，例如选 3 匹配 123/abc/cba/321 等，直接命中 B-Tree 索引)
    seq_count = params.get("seq_count", [""])[0].strip()
    seq_dir = params.get("seq_dir", ["any"])[0].strip().lower()
    if seq_count.isdigit() and int(seq_count) >= 2:
        s_cnt = int(seq_count)
        if seq_dir == "asc":
            where_clauses.append("max_seq_asc >= ?")
            bind_params.append(s_cnt)
        elif seq_dir == "desc":
            where_clauses.append("max_seq_desc >= ?")
            bind_params.append(s_cnt)
        else:
            where_clauses.append("max_seq >= ?")
            bind_params.append(s_cnt)

    # 8. 靓号规则：形态结构 (方案 A: 形态家族自适应，兼具极致性能与多长度兼顾)
    pattern = params.get("pattern", [""])[0].strip().lower()
    if pattern:
        if pattern == "palindrome":
            where_clauses.append("is_palindrome = 1")
        else:
            # 性能关键：利用 patterns 部分索引，直接绕过 950 万无形态行，使形态检索由数秒降至 15ms 内
            where_clauses.append("patterns IS NOT NULL AND patterns != ''")
            if pattern == "pairs":
                # 叠字双叠家族：
                # 4位: AABB
                # 5位: AAABB / AABBB
                # 6位: AAABBB / AABBCC
                if 6 in selected_lengths and len(selected_lengths) == 1:
                    where_clauses.append("(patterns LIKE '%pairs%' OR patterns LIKE '%aaabbb%' OR patterns LIKE '%aabbcc%')")
                elif 5 in selected_lengths and len(selected_lengths) == 1:
                    where_clauses.append("(patterns LIKE '%pairs%' OR patterns LIKE '%aaabb%' OR patterns LIKE '%aabbb%')")
                elif 4 in selected_lengths and len(selected_lengths) == 1:
                    where_clauses.append("(patterns LIKE '%pairs%' OR patterns LIKE '%aabb%')")
                else:
                    where_clauses.append("(patterns LIKE '%pairs%' OR (mode LIKE '4%' AND patterns LIKE '%aabb%') OR patterns LIKE '%aaabbb%' OR patterns LIKE '%aabbcc%')")
            elif pattern == "alternating":
                # 周期交替家族：
                # 4位: ABAB
                # 5位: ABABA
                # 6位: ABABAB
                if 6 in selected_lengths and len(selected_lengths) == 1:
                    where_clauses.append("(patterns LIKE '%alternating%' OR patterns LIKE '%ababab%')")
                elif 5 in selected_lengths and len(selected_lengths) == 1:
                    where_clauses.append("(patterns LIKE '%alternating%' OR patterns LIKE '%ababa%')")
                elif 4 in selected_lengths and len(selected_lengths) == 1:
                    where_clauses.append("(patterns LIKE '%alternating%' OR patterns LIKE '%abab%')")
                else:
                    where_clauses.append("(patterns LIKE '%alternating%' OR (mode LIKE '4%' AND patterns LIKE '%abab%') OR patterns LIKE '%ababab%')")
            elif pattern == "twins":
                # 重叠双胞胎家族：6位专属 ABCABC
                where_clauses.append("(patterns LIKE '%twins%' OR patterns LIKE '%abcabc%')")
                if not selected_lengths:
                    p_modes = resolve_candidate_modes([6], chk_letter, chk_digit, chk_hyphen)
                    if p_modes:
                        pl = ",".join("?" for _ in p_modes)
                        where_clauses.append(f"mode IN ({pl})")
                        bind_params.extend(p_modes)
            elif pattern == "one_diff":
                # 头尾带一/大豹：AAAB, BAAA, AAAAB, AAAAAB
                if 6 in selected_lengths and len(selected_lengths) == 1:
                    where_clauses.append("(patterns LIKE '%one_diff%' OR patterns LIKE '%aaaaab%' OR patterns LIKE '%baaaaa%')")
                elif 5 in selected_lengths and len(selected_lengths) == 1:
                    where_clauses.append("(patterns LIKE '%one_diff%' OR patterns LIKE '%aaaab%' OR patterns LIKE '%baaaa%')")
                elif 4 in selected_lengths and len(selected_lengths) == 1:
                    where_clauses.append("(patterns LIKE '%one_diff%' OR patterns LIKE '%aaab%' OR patterns LIKE '%baaa%')")
                else:
                    where_clauses.append("(patterns LIKE '%one_diff%' OR (mode LIKE '4%' AND (patterns LIKE '%aaab%' OR patterns LIKE '%baaa%')))")
            else:
                where_clauses.append("patterns LIKE ?")
                bind_params.append(f"%{pattern}%")

                # 兼容具体形态的自动索引锚定
                if not selected_lengths:
                    if pattern in ("aaabbb", "aabbcc", "ababab", "abcabc"):
                        p_modes = resolve_candidate_modes([6], chk_letter, chk_digit, chk_hyphen)
                        if p_modes:
                            pl = ",".join("?" for _ in p_modes)
                            where_clauses.append(f"mode IN ({pl})")
                            bind_params.extend(p_modes)
                    elif pattern in ("aaabb", "aabbb", "aabaa", "ababa"):
                        p_modes = resolve_candidate_modes([5], chk_letter, chk_digit, chk_hyphen)
                        if p_modes:
                            pl = ",".join("?" for _ in p_modes)
                            where_clauses.append(f"mode IN ({pl})")
                            bind_params.extend(p_modes)
                    elif pattern in ("abba", "aaab", "baaa"):
                        p_modes = resolve_candidate_modes([4], chk_letter, chk_digit, chk_hyphen)
                        if p_modes:
                            pl = ",".join("?" for _ in p_modes)
                            where_clauses.append(f"mode IN ({pl})")
                            bind_params.extend(p_modes)

    # 9. 靓号规则：自然发音 (易读元音辅音交替双拼)
    pronounceable = params.get("pronounceable", ["0"])[0] == "1"
    if pronounceable:
        where_clauses.append("is_pronounceable = 1")

    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
    return where_sql, bind_params

class HubHandler(BaseHTTPRequestHandler):
    server_version = "DomainHub-Master/2.0"

    def log_message(self, format, *args):
        # 提取 HTTP 状态码
        code_str = ""
        if len(args) >= 2 and str(args[1]).isdigit():
            code_str = str(args[1])

        # 高频只读轮询接口在 2xx/3xx 成功态下静默放行，杜绝日常定时拉取刷屏
        if not code_str or code_str.startswith("2") or code_str.startswith("3"):
            clean_path = self.path.split("?")[0].rstrip("/")
            silent_paths = (
                "/api/agent/heartbeat",
                "/api/stats",
                "/api/nodes",
                "/api/tasks",
                "/api/domain/batch_recheck/status",
                "/api/expiring/list",
                "/api/domains",
                "/favicon.ico",
            )
            if clean_path in silent_paths or clean_path in ("", "/index.html"):
                return

        sys.stderr.write(f"[{get_beijing_time_str()}] {self.address_string()} - {format % args}\n")

    def send_json(self, data, code=200):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Hub-Token")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Hub-Token")
        self.end_headers()

    def read_json_body(self):
        try:
            content_length = int(self.headers.get("Content-Length", 0))
            if content_length == 0:
                return {}
            body = self.rfile.read(content_length).decode("utf-8")
            return json.loads(body)
        except Exception as e:
            sys.stderr.write(f"JSON解析异常: {e}\n")
            return {}

    def verify_agent_token(self):
        """校验 Agent 携带的 Bearer Token 或 X-Hub-Token"""
        expected = get_current_token()
        auth_hdr = self.headers.get("Authorization", "").strip()
        custom_hdr = self.headers.get("X-Hub-Token", "").strip()

        token = ""
        if auth_hdr.lower().startswith("bearer "):
            token = auth_hdr[7:].strip()
        elif custom_hdr:
            token = custom_hdr

        if not token or token != expected:
            return False
        return True

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        params = urllib.parse.parse_qs(parsed.query)

        # 1. 静态主页与资源文件服务 (全面支持本地化 js/css)
        clean_path = path.lstrip("/")
        if clean_path.startswith("static/"):
            clean_path = clean_path[len("static/"):]

        if path in ("", "/", "/index.html"):
            clean_path = "index.html"

        static_file = os.path.join(STATIC_DIR, clean_path)
        if os.path.isfile(static_file):
            content_type = "application/octet-stream"
            if static_file.endswith(".html"): content_type = "text/html; charset=utf-8"
            elif static_file.endswith(".js"): content_type = "application/javascript; charset=utf-8"
            elif static_file.endswith(".css"): content_type = "text/css; charset=utf-8"
            elif static_file.endswith(".json"): content_type = "application/json; charset=utf-8"
            elif static_file.endswith(".svg"): content_type = "image/svg+xml"

            with open(static_file, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            if static_file.endswith(".html"):
                self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
            else:
                self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
            self.wfile.write(content)
            return

        # 2. 统计概览 API
        if path == "/api/stats":
            with _STATS_LOCK:
                cached = dict(_CACHED_DOMAIN_STATS)
            total_available = cached["total_available"]
            total_starred = cached["total_starred"]
            total_purchased = cached["total_purchased"]
            total_registered = cached["total_registered"]
            today_found = cached["today_found"]
            mode_stats = cached["mode_stats"]

            with get_db() as conn:
                cur = conn.cursor()
                # 30秒内有心跳视为在线 (轻量 nodes 表)
                cur.execute("SELECT COUNT(*), COALESCE(SUM(speed), 0) FROM nodes WHERE (strftime('%s', 'now') - strftime('%s', last_seen)) <= 30 AND status = 'running';")
                active_row = cur.fetchone()
                active_nodes = active_row[0]
                total_speed = round(active_row[1], 1)

                # 全局活跃任务列表 (轻量 tasks 表)
                cur.execute("""
                SELECT t.task_id, t.mode, t.template, t.suffix, t.threads, t.status, t.storage_filter, COALESCE(t.skip_existing, 0) as skip_existing, datetime(t.created_at, '+8 hours') as created_at,
                       COUNT(DISTINCT a.id) as total_shards,
                       SUM(CASE WHEN a.status = 'running' THEN 1 ELSE 0 END) as running_shards,
                       SUM(CASE WHEN a.status = 'completed' THEN 1 ELSE 0 END) as completed_shards,
                       COALESCE(SUM(a.scanned), 0) as scanned,
                       COALESCE(SUM(a.total), 0) as total,
                       COALESCE(SUM(a.speed), 0) as speed,
                       COALESCE(SUM(a.available_count), 0) as available_count
                FROM tasks t
                LEFT JOIN task_assignments a ON (t.task_id = a.task_id OR t.task_id = a.parent_task_id)
                WHERE t.status = 'running' AND (t.is_aid = 0 OR t.is_aid IS NULL)
                GROUP BY t.task_id
                ORDER BY t.created_at DESC;
                """)
                active_tasks = []
                for row in cur.fetchall():
                    item = dict(row)
                    tt = item.get("total", 0) or 0
                    sc = item.get("scanned", 0) or 0
                    if tt > 0 and sc > tt:
                        sc = tt
                    item["scanned"] = sc
                    item["total"] = tt
                    item["progress_pct"] = min(100.0, round((sc / tt * 100), 1)) if tt > 0 else 0.0
                    item["speed"] = round(item.get("speed", 0.0) or 0.0, 1)
                    if item.get("storage_filter"):
                        try:
                            item["storage_filter"] = json.loads(item["storage_filter"])
                        except Exception:
                            pass
                    active_tasks.append(item)

                active_task = active_tasks[0] if active_tasks else None

            self.send_json({
                "code": 0,
                "data": {
                    "total_available": total_available,
                    "total_starred": total_starred,
                    "total_purchased": total_purchased,
                    "total_registered": total_registered,
                    "today_found": today_found,
                    "mode_stats": mode_stats,
                    "active_nodes": active_nodes,
                    "total_speed": total_speed,
                    "active_task": active_task,
                    "active_tasks": active_tasks
                }
            })
            return

        # 3. 节点列表 API
        if path == "/api/nodes":
            with get_db() as conn:
                cur = conn.cursor()
                cur.execute("""
                SELECT 
                    node_id, ip, os_info, agent_version, agent_uuid, status, current_task_id,
                    mode, shard, scanned, total, speed, available_count,
                    last_seen,
                    (strftime('%s', 'now') - strftime('%s', last_seen)) as idle_sec
                FROM nodes
                ORDER BY node_id ASC;
                """)
                nodes = []
                for row in cur.fetchall():
                    idle = row["idle_sec"]
                    is_online = idle <= 35
                    effective_status = row["status"] if is_online else "offline"
                    sc = row["scanned"] or 0
                    tt = row["total"] or 0
                    if tt > 0 and sc > tt:
                        sc = tt
                    nodes.append({
                        "node_id": row["node_id"],
                        "agent_uuid": row["agent_uuid"] or "",
                        "ip": row["ip"] or "",
                        "os_info": row["os_info"] or "",
                        "agent_version": row["agent_version"] or "1.0",
                        "status": effective_status,
                        "current_task_id": row["current_task_id"],
                        "mode": row["mode"],
                        "shard": row["shard"],
                        "scanned": sc,
                        "total": tt,
                        "speed": row["speed"] if is_online else 0.0,
                        "available_count": row["available_count"],
                        "idle_sec": idle,
                        "last_seen": row["last_seen"]
                    })
            self.send_json({"code": 0, "data": nodes})
            return

        # 4. 任务列表 API
        if path == "/api/tasks":
            with get_db() as conn:
                cur = conn.cursor()
                cur.execute("""
                SELECT task_id, mode, suffix, threads, target_nodes, status, storage_filter, datetime(created_at, '+8 hours') as created_at, datetime(updated_at, '+8 hours') as updated_at
                FROM tasks
                WHERE (is_aid = 0 OR is_aid IS NULL)
                ORDER BY tasks.created_at DESC LIMIT 20;
                """)
                tasks = []
                for row in cur.fetchall():
                    t = dict(row)
                    if t.get("storage_filter"):
                        try:
                            t["storage_filter"] = json.loads(t["storage_filter"])
                        except Exception:
                            pass
                    cur.execute("""
                    SELECT node_id, shard_num, shard_total, status, scanned, total, speed, available_count, is_aid, aid_for
                    FROM task_assignments WHERE task_id = ? OR parent_task_id = ? ORDER BY id ASC;
                    """, (t["task_id"], t["task_id"]))
                    assignments = []
                    for a in cur.fetchall():
                        ad = dict(a)
                        asc = ad.get("scanned", 0) or 0
                        att = ad.get("total", 0) or 0
                        if att > 0 and asc > att:
                            asc = att
                        ad["scanned"] = asc
                        ad["total"] = att
                        assignments.append(ad)
                    t["assignments"] = assignments
                    tasks.append(t)
            self.send_json({"code": 0, "data": tasks})
            return

        # 5. Token 查询 API
        if path == "/api/token":
            tok = get_current_token()
            self.send_json({"code": 0, "data": {"token": tok}})
            return

        # 6. 域名分页与智能筛选 API
        if path == "/api/domains":
            page = max(1, int(params.get("page", ["1"])[0]))
            limit = min(200, max(10, int(params.get("limit", ["50"])[0])))

            # 优先走全内存列式位图搜索引擎 (5~30ms 毫秒级直出，支持翻页缓存)
            if MEM_INDEX is not None and MEM_INDEX.ready:
                try:
                    mem_res = MEM_INDEX.query(params, {
                        "resolve_candidate_modes": resolve_candidate_modes,
                        "is_template_pattern": is_template_pattern,
                        "compile_template_for_search": compile_template_for_search,
                        "parse_template": parse_template,
                    })
                    if mem_res is not None:
                        total_count, page_doms = mem_res
                        if not page_doms:
                            raw_domains = []
                        else:
                            with get_db() as conn:
                                cur = conn.cursor()
                                ph = ",".join("?" for _ in page_doms)
                                cur.execute(f"""
                                SELECT domain, mode, node_id, status, is_starred, reason, datetime(created_at, '+8 hours') as created_at
                                FROM domains
                                WHERE domain IN ({ph});
                                """, page_doms)
                                row_map = {r["domain"]: dict(r) for r in cur.fetchall()}
                                raw_domains = [row_map[d] for d in page_doms if d in row_map]
                        self.send_json({
                            "code": 0,
                            "data": {
                                "total": total_count,
                                "page": page,
                                "limit": limit,
                                "list": raw_domains
                            }
                        })
                        return
                except Exception as e:
                    sys.stderr.write(f"[{get_beijing_time_str()}] [MemIndex] 查询异常，回退 SQLite: {e}\n")

            where_sql, bind_params = build_domain_filters(params)
            offset = (page - 1) * limit

            has_complex_filters = bool(
                params.get("q", [""])[0].strip() or
                params.get("has_vowel", ["0"])[0] == "1" or
                params.get("exclude_rare", ["0"])[0] == "1" or
                params.get("prefix", [""])[0].strip() or
                params.get("suffix", [""])[0].strip() or
                params.get("repeat_count", [""])[0].strip() or
                params.get("seq_count", [""])[0].strip() or
                params.get("pattern", [""])[0].strip() or
                params.get("pronounceable", ["0"])[0] in ("1", "true") or
                params.get("exclude_chars", [""])[0].strip()
            )

            with _STATS_LOCK:
                cached_data = dict(_CACHED_DOMAIN_STATS)
            with get_db() as conn:
                cur = conn.cursor()
                # 极速快显优化：当没有自定义复杂过滤、仅浏览"全部可用"、"收藏星标"或按模式维度多选时，直接命中内存统计缓存，杜绝千万行全表扫描 COUNT
                if (not where_sql or where_sql == "WHERE status = ?") and bind_params == ["available"]:
                    total_count = cached_data.get("total_available", 0)
                elif where_sql == "WHERE is_starred = 1" and not bind_params:
                    total_count = cached_data.get("total_starred", 0)
                elif not has_complex_filters and where_sql.startswith("WHERE status = ? AND mode IN (") and bind_params and bind_params[0] == "available":
                    modes_to_sum = bind_params[1:]
                    mode_stats = cached_data.get("mode_stats", {})
                    total_count = sum(mode_stats.get(m, 0) for m in modes_to_sum)
                elif not has_complex_filters and where_sql == "WHERE status = ? AND mode = ?" and bind_params and bind_params[0] == "available":
                    total_count = cached_data.get("mode_stats", {}).get(bind_params[1], 0)
                else:
                    cur.execute(f"SELECT COUNT(*) FROM domains {where_sql};", bind_params)
                    total_count = cur.fetchone()[0]

                cur.execute(f"""
                SELECT domain, mode, node_id, status, is_starred, reason, datetime(created_at, '+8 hours') as created_at
                FROM domains
                {where_sql}
                ORDER BY domains.created_at DESC
                LIMIT ? OFFSET ?;
                """, bind_params + [limit, offset])

                raw_domains = [dict(row) for row in cur.fetchall()]

            self.send_json({
                "code": 0,
                "data": {
                    "total": total_count,
                    "page": page,
                    "limit": limit,
                    "list": raw_domains
                }
            })
            return


        # 8. 存量资产批量复验状态 API
        if path == "/api/domain/batch_recheck/status":
            self.send_json({"code": 0, "data": BATCH_RECHECK_STATE})
            return

        # 9. Agent 拉取本地已收录资产过滤器 (标准模式优先下发 100KB 精确分片位图 BMAP，模板模式降级为 BLMF 布隆)
        if path == "/api/agent/existing_bloom":
            if not self.verify_agent_token():
                self.send_json({"code": 401, "msg": "Unauthorized: 无效或缺失 Token"}, 401)
                return
            t_mode = params.get("mode", [""])[0].strip()
            use_zlib = params.get("compress", ["0"])[0] == "1"
            s_idx_raw = params.get("start_idx", [""])[0].strip()
            e_idx_raw = params.get("end_idx", [""])[0].strip()

            payload = None
            cnt = 0
            if s_idx_raw.isdigit() and e_idx_raw.isdigit() and t_mode and not t_mode.startswith("tpl_"):
                s_idx = int(s_idx_raw)
                e_idx = int(e_idx_raw)
                if 0 < e_idx - s_idx <= 100_000_000:
                    t_len = int(params.get("length", ["4"])[0] or 4)
                    t_let = params.get("letters", ["1"])[0] == "1"
                    t_dig = params.get("digits", ["0"])[0] == "1"
                    t_hyp = params.get("hyphen", ["0"])[0] == "1"
                    t_suf = params.get("suffix", ["com"])[0].strip().lower() or "com"
                    bmap_res = get_shard_bitmap_bytes(t_mode, t_len, t_let, t_dig, t_hyp, t_suf, s_idx, e_idx)
                    if bmap_res is not None:
                        payload, cnt = bmap_res

            if payload is None:
                payload, cnt = get_or_build_bloom_bytes(t_mode)

            if use_zlib and payload:
                import zlib
                payload = zlib.compress(payload, level=1)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-Bloom-Count", str(cnt))
            self.end_headers()
            self.wfile.write(payload)
            return

        # 10. 临期捡漏池列表 API
        if path == "/api/expiring/list":
            epp_filter = params.get("epp_status", ["all"])[0].strip()
            page = max(1, int(params.get("page", ["1"])[0]))
            limit = min(200, max(10, int(params.get("limit", ["50"])[0])))
            offset = (page - 1) * limit
            with get_db() as conn:
                cur = conn.cursor()
                cur.execute("SELECT epp_status, COUNT(*) as cnt FROM expiring_domains GROUP BY epp_status;")
                counts = {r["epp_status"]: r["cnt"] for r in cur.fetchall()}
                where_sql = ""
                bind = []
                if epp_filter and epp_filter != "all":
                    where_sql = "WHERE epp_status = ?"
                    bind.append(epp_filter)
                cur.execute(f"SELECT COUNT(*) FROM expiring_domains {where_sql};", bind)
                total = cur.fetchone()[0]
                cur.execute(f"""
                SELECT domain, mode, node_id, epp_status, expires_at,
                       datetime(last_checked, '+8 hours') as last_checked,
                       datetime(created_at, '+8 hours') as created_at
                FROM expiring_domains
                {where_sql}
                ORDER BY CASE epp_status WHEN 'released' THEN 0 WHEN 'pendingDelete' THEN 1 ELSE 2 END, updated_at DESC
                LIMIT ? OFFSET ?;
                """, bind + [limit, offset])
                items = [dict(r) for r in cur.fetchall()]
            self.send_json({
                "code": 0,
                "data": {
                    "list": items,
                    "total": total,
                    "page": page,
                    "limit": limit,
                    "counts": {
                        "pendingDelete": counts.get("pendingDelete", 0),
                        "redemptionPeriod": counts.get("redemptionPeriod", 0),
                        "released": counts.get("released", 0),
                        "total": sum(counts.values())
                    },
                    "recheck_state": EXPIRING_RECHECK_STATE
                }
            })
            return

        # 11. 获取飞书通知配置 API (脱敏返回 Webhook)
        if path == "/api/settings/feishu":
            webhook, enabled = get_feishu_config()
            masked = ""
            if webhook:
                masked = (webhook[:45] + "..." + webhook[-6:]) if len(webhook) > 55 else webhook
            self.send_json({
                "code": 0,
                "data": {
                    "configured": bool(webhook),
                    "masked_webhook": masked,
                    "enabled": enabled
                }
            })
            return

        self.send_error(404, "Endpoint Not Found")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # -------------------------------------------------------------
        # 一、 Agent 端专用接口 (必须经 Token 鉴权认证)
        # -------------------------------------------------------------
        if path.startswith("/api/agent/"):
            if not self.verify_agent_token():
                self.send_json({"code": 401, "msg": "Unauthorized: 无效或缺失 Token"}, 401)
                return

            # 1. Agent 自动注册 (握手)
            if path == "/api/agent/register":
                data = self.read_json_body()
                raw_node_id = data.get("node_id", "").strip()
                agent_uuid = data.get("agent_uuid", "").strip()
                if not raw_node_id and not agent_uuid:
                    self.send_json({"code": 1, "msg": "node_id or agent_uuid is required"}, 400)
                    return
                client_ip = self.client_address[0]
                os_info = data.get("os_info", "")
                version = data.get("version", "1.0")

                with get_db() as conn:
                    effective_node_id, bound_uuid = resolve_node_identity(conn, raw_node_id or f"node_{agent_uuid[-6:]}", agent_uuid)
                    conn.execute("""
                    INSERT INTO nodes (node_id, ip, os_info, agent_version, agent_uuid, status, last_seen)
                    VALUES (?, ?, ?, ?, ?, 'idle', CURRENT_TIMESTAMP)
                    ON CONFLICT(node_id) DO UPDATE SET
                        ip = excluded.ip,
                        os_info = excluded.os_info,
                        agent_version = excluded.agent_version,
                        agent_uuid = COALESCE(excluded.agent_uuid, nodes.agent_uuid),
                        last_seen = CURRENT_TIMESTAMP;
                    """, (effective_node_id, client_ip, os_info, version, bound_uuid))
                    conn.commit()

                self.send_json({"code": 0, "msg": "注册成功", "node_id": effective_node_id, "agent_uuid": bound_uuid})
                return

            # 2. Agent 心跳上报与任务指令获取
            if path == "/api/agent/heartbeat":
                data = self.read_json_body()
                raw_node_id = data.get("node_id", "").strip()
                agent_uuid = data.get("agent_uuid", "").strip()
                if not raw_node_id and not agent_uuid:
                    self.send_json({"code": 1, "msg": "node_id or agent_uuid is required"}, 400)
                    return

                task_id = data.get("task_id", "")
                mode = data.get("mode", "")
                shard = data.get("shard", "")
                scanned = int(data.get("scanned", 0))
                total = int(data.get("total", 0))
                speed = float(data.get("speed", 0.0))
                avail_cnt = int(data.get("available", 0))
                client_status = data.get("status", "idle")
                agent_ver = data.get("version")

                with get_db() as conn:
                    node_id, bound_uuid = resolve_node_identity(conn, raw_node_id or f"node_{agent_uuid[-6:]}", agent_uuid)

                    # 权威 total 与 scanned 保护罩：防止分片动态缩减后 Agent 端产生溢出
                    if task_id:
                        cur = conn.cursor()
                        cur.execute("SELECT total FROM task_assignments WHERE task_id = ? AND node_id = ?;", (task_id, node_id))
                        t_row = cur.fetchone()
                        if t_row and t_row[0] is not None and t_row[0] > 0:
                            total = t_row[0]

                    if total > 0 and scanned > total:
                        scanned = total

                    # 更新节点状态
                    conn.execute("""
                    INSERT INTO nodes (node_id, ip, status, current_task_id, mode, shard, scanned, total, speed, available_count, agent_version, agent_uuid, last_seen)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, '1.0'), ?, CURRENT_TIMESTAMP)
                    ON CONFLICT(node_id) DO UPDATE SET
                        ip = excluded.ip,
                        status = excluded.status,
                        current_task_id = excluded.current_task_id,
                        mode = excluded.mode,
                        shard = excluded.shard,
                        scanned = CASE 
                            WHEN (SELECT total FROM task_assignments WHERE task_id = excluded.current_task_id AND node_id = excluded.node_id) IS NOT NULL 
                                 AND (SELECT total FROM task_assignments WHERE task_id = excluded.current_task_id AND node_id = excluded.node_id) > 0
                            THEN MIN(excluded.scanned, (SELECT total FROM task_assignments WHERE task_id = excluded.current_task_id AND node_id = excluded.node_id))
                            WHEN excluded.total > 0
                            THEN MIN(excluded.scanned, excluded.total)
                            ELSE excluded.scanned
                        END,
                        total = CASE 
                            WHEN (SELECT total FROM task_assignments WHERE task_id = excluded.current_task_id AND node_id = excluded.node_id) IS NOT NULL 
                            THEN (SELECT total FROM task_assignments WHERE task_id = excluded.current_task_id AND node_id = excluded.node_id)
                            ELSE excluded.total 
                        END,
                        speed = excluded.speed,
                        available_count = excluded.available_count,
                        agent_version = CASE WHEN excluded.agent_version IS NOT NULL AND excluded.agent_version != '' THEN excluded.agent_version ELSE nodes.agent_version END,
                        agent_uuid = COALESCE(excluded.agent_uuid, nodes.agent_uuid),
                        last_seen = CURRENT_TIMESTAMP;
                    """, (node_id, self.client_address[0], client_status, task_id, mode, shard, scanned, total, speed, avail_cnt, agent_ver, bound_uuid))

                    # 如果在跑任务，同步更新任务分片进度
                    if task_id:
                        effective_assign_status = client_status
                        if client_status == "completed" or (total > 0 and scanned >= total):
                            effective_assign_status = "completed"

                        conn.execute("""
                        UPDATE task_assignments SET
                            scanned = CASE WHEN total > 0 THEN MIN(?, total) ELSE ? END,
                            speed = ?, available_count = ?, status = ?, updated_at = CURRENT_TIMESTAMP
                        WHERE task_id = ? AND node_id = ?;
                        """, (scanned, scanned, speed, avail_cnt, effective_assign_status, task_id, node_id))

                        if effective_assign_status == "completed":
                            conn.execute("UPDATE tasks SET status = 'completed', updated_at = CURRENT_TIMESTAMP WHERE task_id = ? AND is_aid = 1;", (task_id,))

                        # 检查当前主任务是否所有参与分片均已完成
                        p_id = task_id
                        cur = conn.cursor()
                        cur.execute("SELECT parent_task_id FROM tasks WHERE task_id = ?;", (task_id,))
                        p_row = cur.fetchone()
                        if p_row and p_row[0]:
                            p_id = p_row[0]

                        cur.execute("""
                        SELECT COUNT(*) as total_shards,
                               SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) as completed_shards,
                               SUM(CASE WHEN status IN ('pending', 'running') THEN 1 ELSE 0 END) as active_shards
                        FROM task_assignments WHERE task_id = ? OR parent_task_id = ?;
                        """, (p_id, p_id))
                        task_stat_row = cur.fetchone()
                        if task_stat_row and task_stat_row["active_shards"] == 0:
                            if task_stat_row["completed_shards"] > 0:
                                conn.execute("UPDATE tasks SET status = 'completed', updated_at = CURRENT_TIMESTAMP WHERE (task_id = ? OR parent_task_id = ?) AND status = 'running';", (p_id, p_id))
                            else:
                                conn.execute("UPDATE tasks SET status = 'stopped', updated_at = CURRENT_TIMESTAMP WHERE (task_id = ? OR parent_task_id = ?) AND status = 'running';", (p_id, p_id))

                    # 检查 Master 是否有为该节点下发的新指令 (获取该节点的最新分配)
                    cur = conn.cursor()
                    cur.execute("""
                    SELECT a.id as assign_id, a.task_id, a.shard_num, a.shard_total, a.status as assign_status, a.scanned as assign_scanned,
                           a.start_idx, a.end_idx, a.total as assign_total, a.is_aid, a.aid_for, a.parent_task_id,
                           t.mode, t.length, t.use_letters, t.use_digits, t.use_hyphen, t.reset_checkpoint, t.suffix, t.threads, t.status as task_status,
                           t.storage_filter, t.template, COALESCE(t.skip_existing, 0) as skip_existing
                    FROM task_assignments a
                    JOIN tasks t ON a.task_id = t.task_id
                    WHERE a.node_id = ?
                    ORDER BY t.created_at DESC, a.id DESC LIMIT 1;
                    """, (node_id,))
                    assign_row = cur.fetchone()
                    conn.commit()

                # 下发指令判定
                command = "IDLE"
                task_payload = None
                trimmed_total = None
                trimmed_end_idx = None

                if assign_row:
                    t_status = assign_row["task_status"]
                    assigned_task_id = assign_row["task_id"]
                    assign_status = assign_row["assign_status"]
                    assign_scanned = assign_row["assign_scanned"] or 0
                    row_keys = assign_row.keys() if hasattr(assign_row, "keys") else []

                    filter_cfg = None
                    if "storage_filter" in row_keys and assign_row["storage_filter"]:
                        try:
                            filter_cfg = json.loads(assign_row["storage_filter"])
                        except Exception:
                            filter_cfg = None

                    # 1. 任务或当前节点分片已被停止
                    if t_status == "stopped" or assign_status == "stopped":
                        if task_id == assigned_task_id and client_status not in ("idle", "completed", "stopped"):
                            command = "STOP"
                        else:
                            command = "IDLE"

                    # 2. 当前节点分片已处于 running 状态
                    elif t_status == "running" and assign_status == "running":
                        if task_id == assigned_task_id and client_status == "running":
                            command = "IDLE"
                            trimmed_total = assign_row["assign_total"]
                            trimmed_end_idx = assign_row["end_idx"]
                        elif client_status not in ("completed",):
                            command = "START"
                            should_reset_ckpt = False
                            task_payload = {
                                "task_id": assigned_task_id,
                                "parent_task_id": assign_row["parent_task_id"] if "parent_task_id" in row_keys else "",
                                "mode": assign_row["mode"],
                                "length": assign_row["length"] if "length" in row_keys and assign_row["length"] is not None else 4,
                                "use_letters": bool(assign_row["use_letters"]) if "use_letters" in row_keys and assign_row["use_letters"] is not None else True,
                                "use_digits": bool(assign_row["use_digits"]) if "use_digits" in row_keys and assign_row["use_digits"] is not None else False,
                                "use_hyphen": bool(assign_row["use_hyphen"]) if "use_hyphen" in row_keys and assign_row["use_hyphen"] is not None else False,
                                "reset_checkpoint": should_reset_ckpt,
                                "suffix": assign_row["suffix"],
                                "start_idx": assign_row["start_idx"] if "start_idx" in row_keys else None,
                                "end_idx": assign_row["end_idx"] if "end_idx" in row_keys else None,
                                "total": assign_row["assign_total"] if "assign_total" in row_keys and assign_row["assign_total"] is not None else 0,
                                "shard_num": assign_row["shard_num"],
                                "shard_total": assign_row["shard_total"],
                                "threads": assign_row["threads"],
                                "is_aid": bool(assign_row["is_aid"]) if "is_aid" in row_keys and assign_row["is_aid"] is not None else False,
                                "aid_for": assign_row["aid_for"] if "aid_for" in row_keys and assign_row["aid_for"] is not None else "",
                                "storage_filter": filter_cfg,
                                "task_type": "template" if "template" in row_keys and assign_row["template"] else "standard",
                                "template": assign_row["template"] if "template" in row_keys and assign_row["template"] else "",
                                "skip_existing": bool(assign_row["skip_existing"]) if "skip_existing" in row_keys and assign_row["skip_existing"] is not None else False
                            }

                    # 3. 分片处于 pending 状态，立即下发 START
                    elif t_status == "running" and assign_status == "pending":
                        command = "START"
                        should_reset_ckpt = False
                        if assign_status == "pending" and assign_scanned == 0:
                            should_reset_ckpt = bool(assign_row["reset_checkpoint"]) if "reset_checkpoint" in row_keys and assign_row["reset_checkpoint"] is not None else False

                        task_payload = {
                            "task_id": assigned_task_id,
                            "parent_task_id": assign_row["parent_task_id"] if "parent_task_id" in row_keys else "",
                            "mode": assign_row["mode"],
                            "length": assign_row["length"] if "length" in row_keys and assign_row["length"] is not None else 4,
                            "use_letters": bool(assign_row["use_letters"]) if "use_letters" in row_keys and assign_row["use_letters"] is not None else True,
                            "use_digits": bool(assign_row["use_digits"]) if "use_digits" in row_keys and assign_row["use_digits"] is not None else False,
                            "use_hyphen": bool(assign_row["use_hyphen"]) if "use_hyphen" in row_keys and assign_row["use_hyphen"] is not None else False,
                            "reset_checkpoint": should_reset_ckpt,
                            "suffix": assign_row["suffix"],
                            "start_idx": assign_row["start_idx"] if "start_idx" in row_keys else None,
                            "end_idx": assign_row["end_idx"] if "end_idx" in row_keys else None,
                            "total": assign_row["assign_total"] if "assign_total" in row_keys and assign_row["assign_total"] is not None else 0,
                            "shard_num": assign_row["shard_num"],
                            "shard_total": assign_row["shard_total"],
                            "threads": assign_row["threads"],
                            "is_aid": bool(assign_row["is_aid"]) if "is_aid" in row_keys and assign_row["is_aid"] is not None else False,
                            "aid_for": assign_row["aid_for"] if "aid_for" in row_keys and assign_row["aid_for"] is not None else "",
                            "storage_filter": filter_cfg,
                            "task_type": "template" if "template" in row_keys and assign_row["template"] else "standard",
                            "template": assign_row["template"] if "template" in row_keys and assign_row["template"] else "",
                            "skip_existing": bool(assign_row["skip_existing"]) if "skip_existing" in row_keys and assign_row["skip_existing"] is not None else False
                        }
                        with get_db() as conn:
                            conn.execute("UPDATE task_assignments SET status = 'running', updated_at = CURRENT_TIMESTAMP WHERE id = ?;", (assign_row["assign_id"],))
                            conn.commit()

                # 4. 尾部工作窃取 (Work-Stealing / 尾部援助接力)
                # 当节点空闲 (idle 或已跑完 completed)，自动从集群中最慢节点的未扫尾部切取任务接力加速
                # 加 WORK_STEAL_LOCK 互斥锁，彻底杜绝多节点同毫秒完成时的争抢碰撞
                is_node_free = (client_status in ("idle", "completed") or (total > 0 and scanned >= total))
                if command == "IDLE" and is_node_free:
                    with WORK_STEAL_LOCK:
                        with get_db() as conn:
                            cur = conn.cursor()
                            # 查找当前是否有正在运行的根主任务
                            cur.execute("""
                            SELECT task_id, mode, length, use_letters, use_digits, use_hyphen, suffix, threads, storage_filter, COALESCE(skip_existing, 0) as skip_existing
                            FROM tasks
                            WHERE status = 'running' AND (is_aid = 0 OR is_aid IS NULL)
                            ORDER BY created_at DESC LIMIT 1;
                            """)
                            parent_task = cur.fetchone()

                            if parent_task:
                                p_task_id = parent_task["task_id"]
                                # 1. 严格权限校验：只有被勾选且实际参与了本次任务初始分片的节点，才允许接力扫尾（绝不拉未被选中的其他空闲节点）
                                cur.execute("""
                                SELECT 1 FROM task_assignments
                                WHERE task_id = ? AND node_id = ? AND (is_aid = 0 OR is_aid IS NULL);
                                """, (p_task_id, node_id))
                                participated = cur.fetchone()

                                # 2. 确认当前节点在该主任务下没有其他未结算的活跃任务
                                cur.execute("""
                                SELECT id FROM task_assignments
                                WHERE (task_id = ? OR parent_task_id = ?) AND node_id = ? AND status IN ('pending', 'running');
                                """, (p_task_id, p_task_id, node_id))
                                active_on_node = cur.fetchall()

                                if participated and not active_on_node:
                                    # 寻找当前主任务下剩余工作量最大且处于 running 的慢节点分片
                                    cur.execute("""
                                    SELECT a.id, a.task_id, a.node_id, a.shard_num, a.shard_total, a.scanned, a.total, a.start_idx, a.end_idx
                                    FROM task_assignments a
                                    WHERE (a.task_id = ? OR a.parent_task_id = ?)
                                      AND a.status = 'running'
                                      AND a.node_id != ?
                                    ORDER BY (a.total - a.scanned) DESC;
                                    """, (p_task_id, p_task_id, node_id))
                                    candidates = cur.fetchall()

                                    for cand in candidates:
                                        s_idx, e_idx, cur_tot = ensure_assignment_bounds(conn, cand, parent_task)
                                        c_scanned = cand["scanned"] or 0
                                        remaining = cur_tot - c_scanned
                                        if remaining >= 1000:
                                            # 触发尾部工作窃取：慢节点剩余任务 >= 1000 时，切出剩余的一半（最多 5 万）给空闲节点接力
                                            slice_size = min(50000, remaining // 2)
                                            slice_end = e_idx
                                            slice_start = slice_end - slice_size
                                            new_cand_end = slice_start
                                            new_cand_total = cur_tot - slice_size

                                            # 1. 动态缩减慢节点的截止线与总任务量，同步将 scanned 限制在 new_cand_total 内
                                            conn.execute("""
                                            UPDATE task_assignments
                                            SET end_idx = ?, total = ?, scanned = MIN(scanned, ?), updated_at = CURRENT_TIMESTAMP
                                            WHERE id = ?;
                                            """, (new_cand_end, new_cand_total, new_cand_total, cand["id"]))

                                            # 同步更新 nodes 表对应条目，彻底防止旧值溢出
                                            conn.execute("""
                                            UPDATE nodes
                                            SET total = ?, scanned = MIN(scanned, ?)
                                            WHERE node_id = ?;
                                            """, (new_cand_total, new_cand_total, cand["node_id"]))

                                            # 2. 为当前空闲节点生成援助子任务
                                            aid_seq = int(time.time() * 1000) % 100000
                                            aid_task_id = f"{p_task_id}_aid_{node_id}_{aid_seq}"
                                            conn.execute("""
                                            INSERT INTO tasks (
                                                task_id, mode, length, use_letters, use_digits, use_hyphen,
                                                reset_checkpoint, suffix, threads, target_nodes, status,
                                                is_aid, parent_task_id, storage_filter, skip_existing
                                            ) VALUES (
                                                ?, ?, ?, ?, ?, ?,
                                                0, ?, ?, ?, 'running',
                                                1, ?, ?, ?
                                            );
                                            """, (
                                                aid_task_id, parent_task["mode"], parent_task["length"],
                                                parent_task["use_letters"], parent_task["use_digits"], parent_task["use_hyphen"],
                                                parent_task["suffix"], parent_task["threads"], json.dumps([node_id]),
                                                p_task_id, parent_task["storage_filter"] if "storage_filter" in parent_task.keys() else None,
                                                parent_task["skip_existing"] if "skip_existing" in parent_task.keys() else 0
                                            ))

                                            # 3. 记录援助分片到 task_assignments
                                            conn.execute("""
                                            INSERT INTO task_assignments (
                                                task_id, node_id, shard_num, shard_total, status,
                                                scanned, total, start_idx, end_idx,
                                                is_aid, aid_for, parent_task_id
                                            ) VALUES (
                                                ?, ?, 0, ?, 'running',
                                                0, ?, ?, ?,
                                                1, ?, ?
                                            );
                                            """, (
                                                aid_task_id, node_id, cand["shard_total"],
                                                slice_size, slice_start, slice_end,
                                                cand["node_id"], p_task_id
                                            ))
                                            conn.commit()

                                            command = "START"
                                            task_payload = {
                                                "task_id": aid_task_id,
                                                "parent_task_id": p_task_id,
                                                "mode": parent_task["mode"],
                                                "length": parent_task["length"],
                                                "use_letters": bool(parent_task["use_letters"]),
                                                "use_digits": bool(parent_task["use_digits"]),
                                                "use_hyphen": bool(parent_task["use_hyphen"]),
                                                "reset_checkpoint": False,
                                                "suffix": parent_task["suffix"],
                                                "start_idx": slice_start,
                                                "end_idx": slice_end,
                                                "total": slice_size,
                                                "shard_num": 0,
                                                "shard_total": cand["shard_total"],
                                                "threads": parent_task["threads"],
                                                "is_aid": True,
                                                "aid_for": cand["node_id"],
                                                "skip_existing": bool(parent_task["skip_existing"]) if "skip_existing" in parent_task.keys() else False
                                            }
                                            print(f"[{get_beijing_time_str()}] ⚡ 触发尾部工作窃取：空闲节点 【{node_id}】 接力援助慢节点 【{cand['node_id']}】，分流尾部区间 [{slice_start:,} ~ {slice_end:,}] (共 {slice_size:,} 个域名)")
                                            break

                resp_payload = {
                    "code": 0,
                    "command": command,
                    "task": task_payload,
                    "assigned_node_id": node_id
                }
                if trimmed_total is not None and trimmed_end_idx is not None:
                    resp_payload["trimmed_total"] = trimmed_total
                    resp_payload["trimmed_end_idx"] = trimmed_end_idx
                self.send_json(resp_payload)
                return

            # 3. Agent 发现可用域名实时入库
            if path == "/api/agent/report":
                data = self.read_json_body()
                domains_to_add = []
                if "domains" in data and isinstance(data["domains"], list):
                    domains_to_add = data["domains"]
                elif "domain" in data:
                    domains_to_add = [data]

                node_id = data.get("node_id", "unknown")
                mode = data.get("mode", "")

                added = 0
                with get_db() as conn:
                    for item in domains_to_add:
                        if isinstance(item, str):
                            d_name = item.strip().lower()
                            d_mode = mode
                            d_reason = "404 未注册"
                        else:
                            d_name = item.get("domain", "").strip().lower()
                            d_mode = item.get("mode", mode)
                            d_reason = item.get("reason", "404 未注册")

                        if not d_name:
                            continue
                        # 过滤拦截 ICANN 官方法定全球保留字 (禁止公众注册)
                        if d_name.split(".")[0].lower() in ICANN_RESERVED_PREFIXES:
                            continue
                        # 严格推导并纠正真实标准 mode，杜绝任何上报源 mode 错位 (主体总长度严格包含连字符)
                        d_mode = derive_domain_mode(d_name)
                        feats = analyze_domain_features(d_name)
                        try:
                            conn.execute("""
                            INSERT INTO domains (
                                domain, mode, node_id, status, reason,
                                max_repeat, max_seq, max_seq_asc, max_seq_desc,
                                is_palindrome, patterns, is_pronounceable, has_vowel, is_clean,
                                created_at, updated_at
                            )
                            VALUES (?, ?, ?, 'available', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                            ON CONFLICT(domain) DO UPDATE SET
                                node_id = excluded.node_id,
                                reason = excluded.reason,
                                max_repeat = excluded.max_repeat,
                                max_seq = excluded.max_seq,
                                max_seq_asc = excluded.max_seq_asc,
                                max_seq_desc = excluded.max_seq_desc,
                                is_palindrome = excluded.is_palindrome,
                                patterns = excluded.patterns,
                                is_pronounceable = excluded.is_pronounceable,
                                has_vowel = excluded.has_vowel,
                                is_clean = excluded.is_clean,
                                updated_at = CURRENT_TIMESTAMP;
                            """, (
                                d_name, d_mode, node_id, d_reason,
                                feats["max_repeat"], feats["max_seq"], feats["max_seq_asc"], feats["max_seq_desc"],
                                feats["is_palindrome"], feats["patterns"], feats["is_pronounceable"],
                                feats["has_vowel"], feats["is_clean"]
                            ))
                            added += 1
                            if MEM_INDEX is not None and MEM_INDEX.ready:
                                MEM_INDEX.upsert_domain(d_name, d_mode, "available", None, feats)
                        except Exception:
                            pass
                    conn.commit()

                if added > 0:
                    mark_stats_dirty()
                    first_dom = domains_to_add[0] if isinstance(domains_to_add[0], str) else domains_to_add[0].get("domain", "")
                    dom_summary = f"{first_dom} 等 {added} 个" if added > 1 else first_dom
                    sys.stderr.write(f"[{get_beijing_time_str()}] [🎯 资产入库] 节点 【{node_id}】 成功上报可用域名: {dom_summary}\n")

                self.send_json({"code": 0, "msg": f"成功保存 {added} 个域名"})
                return

            # 3.1 上报顺手捕获的临期捡漏域名 (pendingDelete / redemptionPeriod)
            if path == "/api/agent/report_expiring":
                data = self.read_json_body()
                items = data.get("domains") or []
                node_id = data.get("node_id", "unknown")
                saved = 0
                with DB_LOCK:
                    with get_db() as conn:
                        for item in items:
                            dom = str(item.get("domain", "")).strip().lower()
                            epp = str(item.get("epp_status", "")).strip()
                            exp_at = str(item.get("expires_at", "")).strip()
                            d_mode = str(item.get("mode", "")).strip() or derive_domain_mode(dom)
                            if not dom or epp not in ("pendingDelete", "redemptionPeriod"):
                                continue
                            if not is_worthy_expiring_domain(dom):
                                continue
                            conn.execute("""
                            INSERT INTO expiring_domains (domain, mode, node_id, epp_status, expires_at, last_checked, created_at, updated_at)
                            VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                            ON CONFLICT(domain) DO UPDATE SET
                                epp_status = excluded.epp_status,
                                expires_at = COALESCE(NULLIF(excluded.expires_at, ''), expiring_domains.expires_at),
                                node_id = excluded.node_id,
                                last_checked = CURRENT_TIMESTAMP,
                                updated_at = CURRENT_TIMESTAMP;
                            """, (dom, d_mode, node_id, epp, exp_at))
                            saved += 1
                        conn.commit()
                self.send_json({"code": 0, "msg": f"已收录 {saved} 个临期域名"})
                return

        # -------------------------------------------------------------
        # 二、 Web 控制台调度与管理接口
        # -------------------------------------------------------------

        # 1. 一键分发扫描任务到选中的节点 (支持 3~5 位自由组合)
        if path == "/api/task/dispatch":
            data = self.read_json_body()
            length = int(data.get("length", 4))
            use_letters = bool(data.get("use_letters", True))
            use_digits = bool(data.get("use_digits", False))
            use_hyphen = bool(data.get("use_hyphen", False))
            reset_checkpoint = bool(data.get("reset_checkpoint", False))
            suffix = data.get("suffix", "com").strip().lower()
            if suffix not in ("com", "net"):
                suffix = "com"
            threads = int(data.get("threads", 25))
            selected_nodes = data.get("nodes", [])

            if not selected_nodes:
                self.send_json({"code": 1, "msg": "必须至少勾选一个在线节点"}, 400)
                return

            # 严格校验：选中的节点必须均处于在线状态 (35 秒内有心跳)
            with get_db() as conn:
                cur = conn.cursor()
                placeholders = ",".join("?" * len(selected_nodes))
                cur.execute(f"""
                SELECT node_id, (strftime('%s', 'now') - strftime('%s', last_seen)) as idle_sec
                FROM nodes WHERE node_id IN ({placeholders});
                """, selected_nodes)
                node_map = {row["node_id"]: (row["idle_sec"] if row["idle_sec"] is not None else 999999) for row in cur.fetchall()}

            offline_nodes = [nid for nid in selected_nodes if nid not in node_map or node_map[nid] > 35]
            if offline_nodes:
                self.send_json({
                    "code": 1,
                    "msg": f"下发失败：节点 【{', '.join(offline_nodes)}】 当前处于离线状态！请先启动其 Agent 或取消勾选该节点。"
                }, 400)
                return

            mode_type = data.get("mode_type")
            if mode_type:
                is_template_mode = (mode_type == "template")
            else:
                is_template_mode = bool(data.get("template"))

            if is_template_mode:
                template_str = (data.get("template") or "").strip()
                if not template_str:
                    self.send_json({"code": 1, "msg": "定向模板表达式不能为空"}, 400)
                    return
                try:
                    slots, total_all = parse_template(template_str)
                except Exception as e:
                    self.send_json({"code": 1, "msg": f"模板语法错误: {str(e)}"}, 400)
                    return
                if total_all <= 0:
                    self.send_json({"code": 1, "msg": "模板解析出的候选总数为 0"}, 400)
                    return
                sample_dom = generate_template_domain(0, slots, suffix)
                sample_name = sample_dom.split('.')[0]
                length = len(sample_name)
                use_letters = 1
                use_digits = 1
                use_hyphen = 1 if '-' in template_str else 0
                clean_tag = re.sub(r'[^a-zA-Z0-9]', '_', template_str).strip('_')
                clean_tag = re.sub(r'_+', '_', clean_tag)
                if len(clean_tag) <= 12:
                    mode = f"tpl_{clean_tag}"
                else:
                    import hashlib
                    h = hashlib.md5(template_str.encode()).hexdigest()[:6]
                    prefix = clean_tag[:8] if clean_tag else "custom"
                    mode = f"tpl_{prefix}_{h}"
            else:
                template_str = None
                if length not in (3, 4, 5, 6):
                    self.send_json({"code": 1, "msg": "字符长度仅支持 3 ~ 6 位"}, 400)
                    return
                if not use_letters and not use_digits:
                    self.send_json({"code": 1, "msg": "必须勾选字母或数字其中一种"}, 400)
                    return

                # 推导标准模式名称，与资产库展示完全统一
                if use_letters and use_digits:
                    type_name = "mix"
                elif use_digits:
                    type_name = "num"
                else:
                    type_name = "letter"
                hyphen_suffix = "-" if use_hyphen else ""
                mode = f"{length}{type_name}{hyphen_suffix}"
                total_all = calc_domain_total(length, use_letters, use_digits, use_hyphen)

            storage_filter = data.get("storage_filter")
            storage_filter_json = json.dumps(storage_filter, ensure_ascii=False) if storage_filter else None
            skip_existing = bool(data.get("skip_existing", False))

            task_id = f"task_{int(datetime.now().timestamp())}_{mode}"
            shard_total = len(selected_nodes)

            with get_db() as conn:
                # 仅针对本次被勾选的节点，停止它们在此前正在执行的分片任务 (绝不影响未被勾选的其他节点继续扫描)
                placeholders = ",".join("?" * len(selected_nodes))
                conn.execute(f"""
                UPDATE task_assignments
                SET status = 'stopped', updated_at = CURRENT_TIMESTAMP
                WHERE node_id IN ({placeholders}) AND status IN ('pending', 'running');
                """, selected_nodes)

                # 对于历史任务，若已没有任何活跃分片 (无 pending 或 running 分片)，自动标记该历史任务为 stopped
                conn.execute("""
                UPDATE tasks
                SET status = 'stopped', updated_at = CURRENT_TIMESTAMP
                WHERE status = 'running'
                  AND NOT EXISTS (
                      SELECT 1 FROM task_assignments a
                      WHERE a.task_id = tasks.task_id AND a.status IN ('pending', 'running')
                  );
                """)

                # 创建新任务
                conn.execute("""
                INSERT INTO tasks (task_id, mode, length, use_letters, use_digits, use_hyphen, reset_checkpoint, suffix, threads, target_nodes, status, storage_filter, template, skip_existing)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, ?, ?);
                """, (task_id, mode, length, 1 if use_letters else 0, 1 if use_digits else 0, 1 if use_hyphen else 0, 1 if reset_checkpoint else 0, suffix, threads, json.dumps(selected_nodes), storage_filter_json, template_str, 1 if skip_existing else 0))

                # 自动为每个勾选的节点分配对应分片 (1/N ... N/N)
                for idx, n_id in enumerate(selected_nodes, start=1):
                    start_idx = ((idx - 1) * total_all) // shard_total
                    end_idx = (idx * total_all) // shard_total
                    total_count = end_idx - start_idx
                    conn.execute("""
                    INSERT INTO task_assignments (task_id, node_id, shard_num, shard_total, status, start_idx, end_idx, total)
                    VALUES (?, ?, ?, ?, 'pending', ?, ?, ?);
                    """, (task_id, n_id, idx, shard_total, start_idx, end_idx, total_count))

                conn.commit()

            if skip_existing:
                if is_template_mode:
                    threading.Thread(target=get_or_build_bloom_bytes, args=(mode,), daemon=True).start()
                else:
                    threading.Thread(target=get_shard_bitmap_bytes, args=(mode, length, use_letters, use_digits, use_hyphen, suffix, 0, 0), daemon=True).start()

            self.send_json({
                "code": 0,
                "msg": f"🎯 定向模板任务已创建！共 {total_all:,} 个组合，已切为 {shard_total} 分片下发" if is_template_mode else f"任务已创建！已自动切为 {shard_total} 分片并下发到选中的节点",
                "task_id": task_id,
                "mode": mode,
                "total": total_all
            })
            return

        # 1.1 修改/更新集群通信 Token
        if path == "/api/token/update":
            data = self.read_json_body()
            new_token = data.get("token", "").strip()
            if not new_token or len(new_token) < 8:
                self.send_json({"code": 1, "msg": "Token 长度不能少于 8 位"}, 400)
                return
            with get_db() as conn:
                conn.execute("""
                INSERT INTO system_config (key, value, updated_at) VALUES ('agent_token', ?, CURRENT_TIMESTAMP)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP;
                """, (new_token,))
                conn.commit()
            global MASTER_TOKEN
            MASTER_TOKEN = new_token
            self.send_json({"code": 0, "msg": "集群通信 Token 已成功更新！", "token": new_token})
            return

        # 2. 停止集群任务
        if path == "/api/task/stop":
            data = self.read_json_body()
            task_id = data.get("task_id", "")
            with get_db() as conn:
                if task_id:
                    conn.execute("UPDATE tasks SET status = 'stopped', updated_at = CURRENT_TIMESTAMP WHERE task_id = ? OR parent_task_id = ?;", (task_id, task_id))
                    conn.execute("UPDATE task_assignments SET status = 'stopped', updated_at = CURRENT_TIMESTAMP WHERE task_id = ? OR parent_task_id = ?;", (task_id, task_id))
                else:
                    conn.execute("UPDATE tasks SET status = 'stopped', updated_at = CURRENT_TIMESTAMP WHERE status = 'running';")
                    conn.execute("UPDATE task_assignments SET status = 'stopped', updated_at = CURRENT_TIMESTAMP WHERE status = 'running';")
                conn.commit()

            self.send_json({"code": 0, "msg": "任务停止指令已广播给所有 Agent"})
            return

        # 3. 移除离线节点
        if path == "/api/nodes/delete":
            data = self.read_json_body()
            node_id = data.get("node_id", "")
            if node_id:
                with get_db() as conn:
                    conn.execute("DELETE FROM nodes WHERE node_id = ?;", (node_id,))
                    conn.commit()
            self.send_json({"code": 0, "msg": "节点记录已清理"})
            return

        # 3.1 一键清理所有离线节点记录
        if path == "/api/nodes/clean_offline":
            with get_db() as conn:
                conn.execute("DELETE FROM nodes WHERE (strftime('%s', 'now') - strftime('%s', last_seen)) > 35;")
                conn.commit()
            self.send_json({"code": 0, "msg": "已清理所有离线节点历史记录"})
            return

        # 4. 重置 / 生成新 Token
        if path == "/api/token/regenerate":
            new_tok = secrets.token_hex(16)
            with get_db() as conn:
                conn.execute("""
                INSERT INTO system_config (key, value, updated_at) VALUES ('agent_token', ?, CURRENT_TIMESTAMP)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP;
                """, (new_tok,))
                conn.commit()
            self.send_json({"code": 0, "msg": "通信 Token 已更新", "data": {"token": new_tok}})
            return

        # 5. 更改域名状态与收藏标记 (收藏与可用性解耦)
        if path == "/api/domain/status":
            data = self.read_json_body()
            domain = data.get("domain", "").strip().lower()
            if not domain:
                self.send_json({"code": 1, "msg": "Domain is required"}, 400)
                return

            with get_db() as conn:
                cur = conn.cursor()
                if "starred" in data:
                    is_s = 1 if data["starred"] else 0
                    conn.execute("""
                    UPDATE domains SET is_starred = ?, updated_at = CURRENT_TIMESTAMP WHERE domain = ?;
                    """, (is_s, domain))
                    final_starred = is_s
                elif data.get("status") == "starred":
                    conn.execute("""
                    UPDATE domains SET is_starred = 1, updated_at = CURRENT_TIMESTAMP WHERE domain = ?;
                    """, (domain,))
                    final_starred = 1
                elif data.get("status") == "unstarred":
                    conn.execute("""
                    UPDATE domains SET is_starred = 0, updated_at = CURRENT_TIMESTAMP WHERE domain = ?;
                    """, (domain,))
                    final_starred = 0
                else:
                    new_status = data.get("status", "available")
                    conn.execute("""
                    UPDATE domains SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE domain = ?;
                    """, (new_status, domain))
                    cur.execute("SELECT is_starred FROM domains WHERE domain = ?;", (domain,))
                    r = cur.fetchone()
                    final_starred = r[0] if r else 0
                conn.commit()

            mark_stats_dirty()
            if MEM_INDEX is not None and MEM_INDEX.ready:
                if "starred" in data or data.get("status") in ("starred", "unstarred"):
                    MEM_INDEX.update_status(domain, is_starred=final_starred)
                else:
                    MEM_INDEX.update_status(domain, status=data.get("status", "available"))
            self.send_json({"code": 0, "msg": "更新成功", "is_starred": final_starred})
            return

        # 6. 实时存活性智能复验 (DNS极速初筛 + Verisign RDAP权威终验)
        if path == "/api/domain/recheck":
            data = self.read_json_body()
            domain = data.get("domain", "").strip().lower()
            is_avail, reason = check_domain_availability(domain)

            with get_db() as conn:
                if not is_avail:
                    conn.execute("UPDATE domains SET status = 'registered', reason = ? WHERE domain = ?;", (reason, domain))
                else:
                    conn.execute("UPDATE domains SET reason = ? WHERE domain = ?;", (reason, domain))
                conn.commit()

            if not is_avail:
                mark_stats_dirty()
                if MEM_INDEX is not None and MEM_INDEX.ready:
                    MEM_INDEX.update_status(domain, status="registered")
            self.send_json({
                "code": 0,
                "data": {
                    "domain": domain,
                    "available": is_avail,
                    "reason": reason
                }
            })
            return

        # 6.1 存量可用资产批量复验
        if path == "/api/domain/batch_recheck":
            data = self.read_json_body()
            mode = data.get("mode", "all")
            nodes = data.get("nodes", [])
            ok, msg = start_batch_recheck(mode, nodes)
            self.send_json({"code": 0 if ok else 1, "msg": msg, "data": BATCH_RECHECK_STATE})
            return

        # 6.2 停止批量复验
        if path == "/api/domain/batch_recheck/stop":
            BATCH_RECHECK_STATE["is_running"] = False
            self.send_json({"code": 0, "msg": "批量复验任务已请求停止"})
            return

        # 7. 单域名权威深度即验 API (Verisign RDAP .com + .net 并行权威双验)
        if path == "/api/domain/inspect":
            data = self.read_json_body()
            raw_d = data.get("domain", "").strip().lower()
            # 协议与格式清洗
            raw_d = re.sub(r"^https?://", "", raw_d)
            raw_d = re.sub(r"^//", "", raw_d)
            raw_d = raw_d.split("/")[0].split(":")[0].strip()

            if not raw_d:
                self.send_json({"code": 1, "msg": "请输入待查域名或字符前缀"}, 400)
                return

            # 若用户输入了带后缀的域名 (如 tesla.xyz, google.com, test.net)，忽视掉后缀只提取前缀
            if "." in raw_d:
                prefix = raw_d.split(".")[0].strip()
            else:
                prefix = raw_d

            if not prefix:
                self.send_json({"code": 1, "msg": "待查前缀不能为空"}, 400)
                return

            domain_com = f"{prefix}.com"
            domain_net = f"{prefix}.net"

            # ⚡ ICANN 全球法定保留字极速短路：微秒级本地直接拦截返回，0 等待秒回！
            if prefix in ICANN_RESERVED_PREFIXES:
                reserved_reason = "ICANN 官方全局法定保留 (禁止公众注册)"
                reserved_rdap = {
                    "registrar": "ICANN / IGO / Red Cross 国际条约官方保留",
                    "created_at": "永久法定保留",
                    "expires_at": "永久法定保留",
                    "updated_at": "",
                    "nameservers": [],
                    "statuses": ["icann reserved", "prohibited registration"],
                    "resolved_ips": []
                }
                com_data = {
                    "domain": domain_com,
                    "available": False,
                    "reason": reserved_reason,
                    "error": None,
                    "rdap": reserved_rdap,
                    "local": None,
                    "is_starred": False
                }
                net_data = {
                    "domain": domain_net,
                    "available": False,
                    "reason": reserved_reason,
                    "error": None,
                    "rdap": reserved_rdap,
                    "local": None,
                    "is_starred": False
                }
                self.send_json({
                    "code": 0,
                    "data": {
                        "prefix": prefix,
                        "com": com_data,
                        "net": net_data,
                        "domain": domain_com,
                        "available": False,
                        "reason": reserved_reason,
                        "error": None,
                        "rdap": reserved_rdap,
                        "local": None,
                        "is_starred": False
                    }
                })
                return

            # 1. 批量查询本地数据库收录情况
            com_local = None
            net_local = None
            with get_db() as conn:
                cur = conn.cursor()
                cur.execute("""
                SELECT domain, mode, node_id, status, is_starred, reason, datetime(created_at, '+8 hours') as created_at
                FROM domains WHERE domain IN (?, ?);
                """, (domain_com, domain_net))
                for row in cur.fetchall():
                    d_row = dict(row)
                    if d_row["domain"] == domain_com:
                        com_local = d_row
                    elif d_row["domain"] == domain_net:
                        net_local = d_row

            # 2. 并行穿透 Verisign RDAP 权威根库 (.com 与 .net 双线程并发查验)
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
                fut_com = executor.submit(inspect_domain_rdap, domain_com)
                fut_net = executor.submit(inspect_domain_rdap, domain_net)
                res_com = fut_com.result()
                res_net = fut_net.result()

            com_data = {
                "domain": domain_com,
                "available": res_com.get("available"),
                "reason": res_com.get("reason"),
                "error": res_com.get("error"),
                "rdap": res_com.get("rdap"),
                "local": com_local,
                "is_starred": bool(com_local and com_local.get("is_starred"))
            }

            net_data = {
                "domain": domain_net,
                "available": res_net.get("available"),
                "reason": res_net.get("reason"),
                "error": res_net.get("error"),
                "rdap": res_net.get("rdap"),
                "local": net_local,
                "is_starred": bool(net_local and net_local.get("is_starred"))
            }

            self.send_json({
                "code": 0,
                "data": {
                    "prefix": prefix,
                    "com": com_data,
                    "net": net_data,
                    # 向下兼容原有单对象字段
                    "domain": domain_com,
                    "available": res_com.get("available"),
                    "reason": res_com.get("reason"),
                    "error": res_com.get("error"),
                    "rdap": res_com.get("rdap"),
                    "local": com_local,
                    "is_starred": bool(com_local and com_local.get("is_starred"))
                }
            })
            return

        # 7.1 单域名立即加入/取消星标收藏 (若不存在于本地库则自动按标准模式收录入库)
        if path == "/api/domain/star_direct":
            data = self.read_json_body()
            target_domain = data.get("domain", "").strip().lower()
            target_domain = re.sub(r"^https?://", "", target_domain)
            target_domain = re.sub(r"^//", "", target_domain)
            target_domain = target_domain.split("/")[0].split(":")[0].strip()
            if not target_domain:
                self.send_json({"code": 1, "msg": "域名不能为空"}, 400)
                return
            if "." not in target_domain:
                target_domain = f"{target_domain}.com"

            is_starred = 1 if data.get("starred", 1) in (1, "1", True) else 0

            # 推导标准特征与 mode (主体总长度严格包含连字符)
            mode_val = derive_domain_mode(target_domain)
            feats = analyze_domain_features(target_domain)

            with DB_LOCK:
                with get_db() as conn:
                    conn.execute("""
                    INSERT INTO domains (
                        domain, mode, node_id, status, is_starred, reason,
                        max_repeat, max_seq, max_seq_asc, max_seq_desc,
                        is_palindrome, patterns, is_pronounceable, has_vowel, is_clean,
                        created_at, updated_at
                    )
                    VALUES (?, ?, 'inspector', 'available', ?, '手动查验收藏', ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
                    ON CONFLICT(domain) DO UPDATE SET
                        is_starred = excluded.is_starred,
                        status = CASE WHEN domains.status = 'registered' THEN 'available' ELSE domains.status END,
                        updated_at = CURRENT_TIMESTAMP;
                    """, (
                        target_domain, mode_val, is_starred,
                        feats["max_repeat"], feats["max_seq"], feats["max_seq_asc"], feats["max_seq_desc"],
                        feats["is_palindrome"], feats["patterns"], feats["is_pronounceable"], feats["has_vowel"], feats["is_clean"]
                    ))
                    conn.commit()

            # 刷新内存缓存统计
            with _STATS_LOCK:
                if is_starred:
                    _CACHED_DOMAIN_STATS["total_starred"] = _CACHED_DOMAIN_STATS.get("total_starred", 0) + 1
                else:
                    _CACHED_DOMAIN_STATS["total_starred"] = max(0, _CACHED_DOMAIN_STATS.get("total_starred", 0) - 1)
            mark_stats_dirty()
            if MEM_INDEX is not None and MEM_INDEX.ready:
                MEM_INDEX.upsert_domain(target_domain, mode_val, "available", is_starred, feats)

            msg = "已成功加入星标收藏！" if is_starred else "已取消星标收藏"
            self.send_json({"code": 0, "msg": msg, "domain": target_domain, "is_starred": is_starred})
            return

        # 7.2 同步域名状态为已注册
        if path == "/api/domain/sync_registered":
            data = self.read_json_body()
            target_domain = data.get("domain", "").strip().lower()
            reason = data.get("reason", "RDAP权威证实已被注册")
            with DB_LOCK:
                with get_db() as conn:
                    conn.execute("UPDATE domains SET status = 'registered', reason = ?, updated_at = CURRENT_TIMESTAMP WHERE domain = ?;", (reason, target_domain))
                    conn.commit()
            mark_stats_dirty()
            if MEM_INDEX is not None and MEM_INDEX.ready:
                MEM_INDEX.update_status(target_domain, status="registered")
            self.send_json({"code": 0, "msg": "本地状态已同步为已注册", "domain": target_domain})
            return

        # 7.3 永久删除指定域名资产 (支持单条或整页批量删除)
        if path == "/api/domain/delete":
            data = self.read_json_body()
            domains_to_del = []
            if "domains" in data and isinstance(data["domains"], list):
                domains_to_del = [str(d).strip().lower() for d in data["domains"] if str(d).strip()]
            elif "domain" in data and str(data["domain"]).strip():
                domains_to_del = [str(data["domain"]).strip().lower()]

            if not domains_to_del:
                self.send_json({"code": 1, "msg": "未指定要删除的域名"}, 400)
                return

            # 去重并做批次上限防护 (单次最多支持 1000 个)
            domains_to_del = list(dict.fromkeys(domains_to_del))[:1000]

            with DB_LOCK:
                with get_db() as conn:
                    placeholders = ",".join("?" for _ in domains_to_del)
                    cur = conn.cursor()
                    cur.execute(f"DELETE FROM domains WHERE domain IN ({placeholders});", domains_to_del)
                    del_count = cur.rowcount
                    conn.commit()

            if del_count > 0:
                mark_stats_dirty()
                if MEM_INDEX is not None and MEM_INDEX.ready:
                    MEM_INDEX.delete_domains(domains_to_del)

            self.send_json({
                "code": 0,
                "msg": f"成功删除 {del_count} 个域名资产",
                "deleted_count": del_count,
                "domains": domains_to_del
            })
            return

        # 8.1 立即复验临期捡漏池
        if path == "/api/expiring/recheck_now":
            ok, msg = run_expiring_recheck(force_all=True, trigger="manual")
            self.send_json({"code": 0 if ok else 1, "msg": msg, "state": EXPIRING_RECHECK_STATE})
            return

        # 8.2 删除临期捡漏池记录
        if path == "/api/expiring/delete":
            data = self.read_json_body()
            doms = data.get("domains") or ([data["domain"]] if data.get("domain") else [])
            doms = [str(d).strip().lower() for d in doms if str(d).strip()][:500]
            if not doms:
                self.send_json({"code": 1, "msg": "未指定要删除的域名"}, 400)
                return
            with DB_LOCK:
                with get_db() as conn:
                    ph = ",".join("?" for _ in doms)
                    cur = conn.cursor()
                    cur.execute(f"DELETE FROM expiring_domains WHERE domain IN ({ph});", doms)
                    cnt = cur.rowcount
                    conn.commit()
            self.send_json({"code": 0, "msg": f"已清理 {cnt} 条捡漏记录"})
            return

        # 8.3 更新或测试飞书群机器人通知
        if path == "/api/settings/feishu":
            data = self.read_json_body()
            action = data.get("action", "save")
            webhook_input = data.get("webhook")
            enabled_input = data.get("enabled")
            if action == "test":
                test_hook = webhook_input.strip() if isinstance(webhook_input, str) and webhook_input.strip() else None
                ok, msg = send_feishu_card(
                    "🔔 Domain Swarm 飞书捡漏通知测试",
                    f"测试成功！当 **临期捡漏池** 中的域名掉落为 **404 可注册** 时，或每日定时巡检发现待删好米时，将自动推送至此群。\n\n发送时间：`{get_beijing_time_str()}`",
                    template_color="blue",
                    force_webhook=test_hook
                )
                self.send_json({"code": 0 if ok else 1, "msg": msg})
                return
            save_feishu_config(
                webhook=(webhook_input if isinstance(webhook_input, str) and webhook_input.strip() else None),
                enabled=(bool(enabled_input) if enabled_input is not None else None)
            )
            self.send_json({"code": 0, "msg": "飞书通知配置已保存"})
            return

        self.send_error(404, "Endpoint Not Found")

def run(port=8088):
    server = ThreadingHTTPServer(("0.0.0.0", port), HubHandler)
    print(f"[{get_beijing_time_str()}] Domain Hub Master 正在监听 0.0.0.0:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDomain Hub 正在安全关闭...")
        server.server_close()

if __name__ == "__main__":
    p = 8088
    if len(sys.argv) > 1:
        p = int(sys.argv[1])
    run(p)

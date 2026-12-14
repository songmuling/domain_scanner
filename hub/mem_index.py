"""
高性能全内存列式位图搜索引擎 (In-Memory Bitmask & Columnar Search Engine)
专为千万级域名资产毫秒级多维组合检索、字符排除、掩码模板与零排序翻页设计。
"""

import os
import re
import time
import struct
import hashlib
import sqlite3
import threading
from collections import OrderedDict

from word_dict import (
    SEMANTIC_WORD,
    SEMANTIC_COMBO,
    SEMANTIC_VARIANT,
    classify_slug_semantics,
)

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    np = None
    HAS_NUMPY = False


# 状态枚举
STATUS_AVAILABLE = 0
STATUS_REGISTERED = 1
STATUS_PURCHASED = 2
STATUS_DELETED = 3

STATUS_STR_TO_U8 = {
    "available": STATUS_AVAILABLE,
    "registered": STATUS_REGISTERED,
    "purchased": STATUS_PURCHASED,
}

# TLD 枚举
TLD_COM = 0
TLD_NET = 1
TLD_OTHER = 2

# flags_u16 位定义
FLAG_HAS_LETTER = 1 << 0
FLAG_HAS_DIGIT = 1 << 1
FLAG_HAS_HYPHEN = 1 << 2
FLAG_HAS_VOWEL = 1 << 3
FLAG_IS_CLEAN = 1 << 4
FLAG_IS_PALINDROME = 1 << 5
FLAG_IS_PRONOUNCE = 1 << 6
FLAG_SEM_WORD = 1 << 7
FLAG_SEM_COMBO = 1 << 8
FLAG_SEM_VARIANT = 1 << 9

# patterns 位掩码 (覆盖所有常见形态，确保 100% 精准)
PAT_BITS = {
    "pairs": 1 << 0,
    "aabb": 1 << 1,
    "aaabb": 1 << 2,
    "aabbb": 1 << 3,
    "aaabbb": 1 << 4,
    "aabbcc": 1 << 5,
    "alternating": 1 << 6,
    "abab": 1 << 7,
    "ababa": 1 << 8,
    "ababab": 1 << 9,
    "twins": 1 << 10,
    "abcabc": 1 << 11,
    "one_diff": 1 << 12,
    "aaab": 1 << 13,
    "baaa": 1 << 14,
    "aaaab": 1 << 15,
    "baaaa": 1 << 16,
    "aaaaab": 1 << 17,
    "baaaaa": 1 << 18,
    "abba": 1 << 19,
    "aabaa": 1 << 20,
}

SLUG_WIDTH = 16  # 覆盖绝大部分 3~16 位域名主体


def _build_char_bit_table():
    """构建 ASCII -> 0..36 bit 映射表 (a-z: 0..25, 0-9: 26..35, '-': 36)"""
    tbl = {}
    for idx, ch in enumerate("abcdefghijklmnopqrstuvwxyz"):
        tbl[ord(ch)] = 1 << idx
        tbl[ord(ch.upper())] = 1 << idx
    for idx, ch in enumerate("0123456789"):
        tbl[ord(ch)] = 1 << (26 + idx)
    tbl[ord("-")] = 1 << 36
    return tbl


_CHAR_BIT_TABLE = _build_char_bit_table()


def compute_char_mask(slug: str) -> int:
    """计算域名主体(SLD)的 37-bit 字符存在位图"""
    m = 0
    for ch in slug:
        b = _CHAR_BIT_TABLE.get(ord(ch))
        if b:
            m |= b
    return m


def compute_exclude_mask(exclude_chars: str) -> int:
    """将用户输入的排除字符转换为 37-bit 禁止掩码"""
    if not exclude_chars:
        return 0
    s = str(exclude_chars)
    for d in (',', '，', '、', ' ', '|', '/', ';', '；', '\t', '\n'):
        s = s.replace(d, '')
    m = 0
    for ch in s.lower():
        b = _CHAR_BIT_TABLE.get(ord(ch))
        if b:
            m |= b
    return m


def parse_patterns_mask(patterns_str: str) -> int:
    if not patterns_str:
        return 0
    m = 0
    for part in str(patterns_str).split(","):
        p = part.strip().lower()
        if p in PAT_BITS:
            m |= PAT_BITS[p]
    return m


def _slug_flags(slug: str, has_vowel: int, is_clean: int, is_pal: int, is_pron: int) -> int:
    f = 0
    has_l = False
    has_d = False
    has_h = False
    for ch in slug:
        if 'a' <= ch <= 'z' or 'A' <= ch <= 'Z':
            has_l = True
        elif '0' <= ch <= '9':
            has_d = True
        elif ch == '-':
            has_h = True
    if has_l:
        f |= FLAG_HAS_LETTER
    if has_d:
        f |= FLAG_HAS_DIGIT
    if has_h:
        f |= FLAG_HAS_HYPHEN
    if has_vowel:
        f |= FLAG_HAS_VOWEL
    if is_clean:
        f |= FLAG_IS_CLEAN
    if is_pal:
        f |= FLAG_IS_PALINDROME
    if is_pron:
        f |= FLAG_IS_PRONOUNCE
    if has_l and not has_d and not has_h:
        sem = classify_slug_semantics(slug)
        if sem & SEMANTIC_WORD:
            f |= FLAG_SEM_WORD
        if sem & SEMANTIC_COMBO:
            f |= FLAG_SEM_COMBO
        if sem & SEMANTIC_VARIANT:
            f |= FLAG_SEM_VARIANT
    return f


class MemDomainIndex:
    """
    千万级域名全内存列式搜索引擎：
    - 主存储区按 created_at DESC 预排序，命中即有序，彻底消除 ORDER BY 排序开销
    - 新增域名进入 recent_rows (同样保持最新在前)，支持实时增量 upsert/status/star/delete
    - 字符排除 (无4/无47等) 使用 uint64 位图按位与，1000万行仅 ~4ms
    - 固定长度掩码模板 (如 VVVVV, LL888) 使用 NumPy 字节矩阵向量化校验，~8ms
    """

    def __init__(self):
        self.ready = False
        self.loading = False
        self.load_cost = 0.0
        self.lock = threading.RLock()

        # 主列式数组 (按 created_at DESC 排列)
        self.count = 0
        self.domains_list = []       # list[str]
        self.domain_to_idx = {}      # dict[str, int]
        self.slug_bytes = None       # np.ndarray (N, SLUG_WIDTH) uint8
        self.slug_len = None         # np.ndarray (N,) uint8
        self.status = None           # np.ndarray (N,) uint8
        self.starred = None          # np.ndarray (N,) uint8
        self.tld = None              # np.ndarray (N,) uint8
        self.mode_id = None          # np.ndarray (N,) uint16
        self.flags = None            # np.ndarray (N,) uint16
        self.pat_mask = None         # np.ndarray (N,) uint32
        self.max_repeat = None       # np.ndarray (N,) uint8
        self.max_seq = None          # np.ndarray (N,) uint8
        self.max_seq_asc = None      # np.ndarray (N,) uint8
        self.max_seq_desc = None     # np.ndarray (N,) uint8
        self.char_mask = None        # np.ndarray (N,) uint64
        self.overflow_slugs = {}     # idx -> slug (仅 len > SLUG_WIDTH)
        self.overflow_pats = {}      # idx -> raw patterns str (未知形态兜底)

        # mode 字符串 <-> uint16 映射
        self.mode_to_id = {}
        self.id_to_mode = []

        # 增量热区 (最新写入的域名，保持最新在前)
        # 每一项: dict(domain, slug, tld_u8, tld_str, mode_id, status, starred, flags, pat_mask, raw_pats,
        #             max_repeat, max_seq, max_seq_asc, max_seq_desc, char_mask)
        self.recent_rows = []
        self.recent_map = {}         # domain -> row dict

        # 分页/总数缓存: key -> (mutation_ver, total_count, cached_domains_or_None)
        self._query_cache = OrderedDict()
        self._mutation_ver = 1

    def _get_or_add_mode_id(self, mode_str: str) -> int:
        m = mode_str or "unknown"
        mid = self.mode_to_id.get(m)
        if mid is None:
            mid = len(self.id_to_mode)
            self.mode_to_id[m] = mid
            self.id_to_mode.append(m)
        return mid

    def load_from_sqlite(self, db_path: str):
        if not HAS_NUMPY:
            return False
        with self.lock:
            if self.loading:
                return False
            self.loading = True

        t0 = time.time()
        try:
            conn = sqlite3.connect(db_path, timeout=30)
            conn.row_factory = None
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) FROM domains;")
            n = cur.fetchone()[0]

            domains_list = [None] * n
            domain_to_idx = {}
            slug_bytes = np.zeros((n, SLUG_WIDTH), dtype=np.uint8)
            slug_len = np.zeros(n, dtype=np.uint8)
            status_arr = np.zeros(n, dtype=np.uint8)
            starred_arr = np.zeros(n, dtype=np.uint8)
            tld_arr = np.zeros(n, dtype=np.uint8)
            mode_id_arr = np.zeros(n, dtype=np.uint16)
            flags_arr = np.zeros(n, dtype=np.uint16)
            pat_mask_arr = np.zeros(n, dtype=np.uint32)
            max_repeat_arr = np.zeros(n, dtype=np.uint8)
            max_seq_arr = np.zeros(n, dtype=np.uint8)
            max_seq_asc_arr = np.zeros(n, dtype=np.uint8)
            max_seq_desc_arr = np.zeros(n, dtype=np.uint8)
            char_mask_arr = np.zeros(n, dtype=np.uint64)
            overflow_slugs = {}
            overflow_pats = {}

            mode_to_id = {}
            id_to_mode = []

            cur.execute("""
                SELECT
                    domain, mode, status, is_starred,
                    COALESCE(max_repeat, 0), COALESCE(max_seq, 0),
                    COALESCE(max_seq_asc, 0), COALESCE(max_seq_desc, 0),
                    COALESCE(is_palindrome, 0), COALESCE(patterns, ''),
                    COALESCE(is_pronounceable, 0), COALESCE(has_vowel, 0),
                    COALESCE(is_clean, 0)
                FROM domains
                ORDER BY created_at DESC;
            """)

            idx = 0
            char_tbl = _CHAR_BIT_TABLE
            pat_bits = PAT_BITS
            status_map = STATUS_STR_TO_U8

            while True:
                rows = cur.fetchmany(50000)
                if not rows:
                    break
                for row in rows:
                    if idx >= n:
                        break
                    dom, mode_s, st_s, star_i, m_rep, m_seq, m_asc, m_desc, is_pal, pats_s, is_pron, has_v, is_cln = row
                    domains_list[idx] = dom
                    domain_to_idx[dom] = idx

                    dot = dom.find(".")
                    if dot > 0:
                        slug = dom[:dot]
                        tld_s = dom[dot + 1:]
                    else:
                        slug = dom
                        tld_s = ""

                    slen = len(slug)
                    slug_len[idx] = min(255, slen)
                    if slen <= SLUG_WIDTH:
                        b = slug.encode("ascii", "ignore")
                        blen = len(b)
                        if blen > 0:
                            slug_bytes[idx, :blen] = np.frombuffer(b, dtype=np.uint8)
                    else:
                        overflow_slugs[idx] = slug

                    if tld_s == "com":
                        tld_arr[idx] = TLD_COM
                    elif tld_s == "net":
                        tld_arr[idx] = TLD_NET
                    else:
                        tld_arr[idx] = TLD_OTHER

                    m_key = mode_s or "unknown"
                    mid = mode_to_id.get(m_key)
                    if mid is None:
                        mid = len(id_to_mode)
                        mode_to_id[m_key] = mid
                        id_to_mode.append(m_key)
                    mode_id_arr[idx] = mid

                    status_arr[idx] = status_map.get(st_s, STATUS_AVAILABLE)
                    starred_arr[idx] = 1 if star_i else 0

                    # flags & char_mask
                    cmask = 0
                    has_l = False
                    has_d = False
                    has_h = False
                    for ch in slug:
                        oc = ord(ch)
                        cb = char_tbl.get(oc)
                        if cb:
                            cmask |= cb
                        if 97 <= oc <= 122 or 65 <= oc <= 90:
                            has_l = True
                        elif 48 <= oc <= 57:
                            has_d = True
                        elif oc == 45:
                            has_h = True
                    char_mask_arr[idx] = cmask

                    fl = 0
                    if has_l:
                        fl |= FLAG_HAS_LETTER
                    if has_d:
                        fl |= FLAG_HAS_DIGIT
                    if has_h:
                        fl |= FLAG_HAS_HYPHEN
                    if has_v:
                        fl |= FLAG_HAS_VOWEL
                    if is_cln:
                        fl |= FLAG_IS_CLEAN
                    if is_pal:
                        fl |= FLAG_IS_PALINDROME
                    if is_pron:
                        fl |= FLAG_IS_PRONOUNCE
                    if has_l and not has_d and not has_h:
                        sem = classify_slug_semantics(slug)
                        if sem & SEMANTIC_WORD:
                            fl |= FLAG_SEM_WORD
                        if sem & SEMANTIC_COMBO:
                            fl |= FLAG_SEM_COMBO
                        if sem & SEMANTIC_VARIANT:
                            fl |= FLAG_SEM_VARIANT
                    flags_arr[idx] = fl

                    if pats_s:
                        pm = 0
                        has_unknown = False
                        for part in pats_s.split(","):
                            p = part.strip().lower()
                            if not p:
                                continue
                            pb = pat_bits.get(p)
                            if pb:
                                pm |= pb
                            else:
                                has_unknown = True
                        pat_mask_arr[idx] = pm
                        if has_unknown:
                            overflow_pats[idx] = pats_s.lower()

                    max_repeat_arr[idx] = min(255, int(m_rep))
                    max_seq_arr[idx] = min(255, int(m_seq))
                    max_seq_asc_arr[idx] = min(255, int(m_asc))
                    max_seq_desc_arr[idx] = min(255, int(m_desc))

                    idx += 1

            conn.close()

            with self.lock:
                self.count = idx
                self.domains_list = domains_list[:idx]
                self.domain_to_idx = domain_to_idx
                self.slug_bytes = slug_bytes[:idx]
                self.slug_len = slug_len[:idx]
                self.status = status_arr[:idx]
                self.starred = starred_arr[:idx]
                self.tld = tld_arr[:idx]
                self.mode_id = mode_id_arr[:idx]
                self.flags = flags_arr[:idx]
                self.pat_mask = pat_mask_arr[:idx]
                self.max_repeat = max_repeat_arr[:idx]
                self.max_seq = max_seq_arr[:idx]
                self.max_seq_asc = max_seq_asc_arr[:idx]
                self.max_seq_desc = max_seq_desc_arr[:idx]
                self.char_mask = char_mask_arr[:idx]
                self.overflow_slugs = overflow_slugs
                self.overflow_pats = overflow_pats
                self.mode_to_id = mode_to_id
                self.id_to_mode = id_to_mode
                self.recent_rows = []
                self.recent_map = {}
                self._query_cache.clear()
                self._mutation_ver += 1
                self.load_cost = round(time.time() - t0, 2)
                self.ready = True
                self.loading = False
            return True
        except Exception as e:
            with self.lock:
                self.loading = False
            raise e

    # ------------------ 实时增量同步接口 ------------------

    def _invalidate(self):
        self._mutation_ver += 1
        self._query_cache.clear()

    def upsert_domain(self, domain: str, mode: str, status: str, is_starred: int, feats: dict):
        if not self.ready:
            return
        dom = domain.strip().lower()
        if not dom:
            return
        with self.lock:
            self._invalidate()
            st_u8 = STATUS_STR_TO_U8.get(status, STATUS_AVAILABLE)
            dot = dom.find(".")
            slug = dom[:dot] if dot > 0 else dom
            tld_s = dom[dot + 1:] if dot > 0 else ""
            tld_u8 = TLD_COM if tld_s == "com" else (TLD_NET if tld_s == "net" else TLD_OTHER)
            mid = self._get_or_add_mode_id(mode)

            fl = _slug_flags(
                slug,
                feats.get("has_vowel", 0),
                feats.get("is_clean", 0),
                feats.get("is_palindrome", 0),
                feats.get("is_pronounceable", 0),
            )
            raw_pats = (feats.get("patterns") or "").lower()
            pm = parse_patterns_mask(raw_pats)
            cm = compute_char_mask(slug)
            m_rep = min(255, int(feats.get("max_repeat", 0) or 0))
            m_seq = min(255, int(feats.get("max_seq", 0) or 0))
            m_asc = min(255, int(feats.get("max_seq_asc", 0) or 0))
            m_desc = min(255, int(feats.get("max_seq_desc", 0) or 0))

            # 若已在 recent_map 中，更新字段
            if dom in self.recent_map:
                r = self.recent_map[dom]
                r["status"] = st_u8
                if is_starred is not None:
                    r["starred"] = 1 if is_starred else 0
                r["mode_id"] = mid
                r["flags"] = fl
                r["pat_mask"] = pm
                r["raw_pats"] = raw_pats
                r["max_repeat"] = m_rep
                r["max_seq"] = m_seq
                r["max_seq_asc"] = m_asc
                r["max_seq_desc"] = m_desc
                r["char_mask"] = cm
                return

            # 若已在主数组，原位更新（若此前被删过则恢复）
            idx = self.domain_to_idx.get(dom)
            if idx is not None:
                self.status[idx] = st_u8
                if is_starred is not None:
                    self.starred[idx] = 1 if is_starred else 0
                self.mode_id[idx] = mid
                self.flags[idx] = fl
                self.pat_mask[idx] = pm
                if raw_pats and any(p.strip() not in PAT_BITS for p in raw_pats.split(",") if p.strip()):
                    self.overflow_pats[idx] = raw_pats
                self.max_repeat[idx] = m_rep
                self.max_seq[idx] = m_seq
                self.max_seq_asc[idx] = m_asc
                self.max_seq_desc[idx] = m_desc
                self.char_mask[idx] = cm
                return

            # 全新域名：插入到 recent_rows 最前面 (最新在前)
            row = {
                "domain": dom,
                "slug": slug,
                "tld_u8": tld_u8,
                "mode_id": mid,
                "status": st_u8,
                "starred": 1 if is_starred else 0,
                "flags": fl,
                "pat_mask": pm,
                "raw_pats": raw_pats,
                "max_repeat": m_rep,
                "max_seq": m_seq,
                "max_seq_asc": m_asc,
                "max_seq_desc": m_desc,
                "char_mask": cm,
            }
            self.recent_rows.insert(0, row)
            self.recent_map[dom] = row

    def update_status(self, domain: str, status: str = None, is_starred: int = None):
        if not self.ready:
            return
        dom = domain.strip().lower()
        with self.lock:
            self._invalidate()
            if dom in self.recent_map:
                r = self.recent_map[dom]
                if status is not None:
                    r["status"] = STATUS_STR_TO_U8.get(status, STATUS_AVAILABLE)
                if is_starred is not None:
                    r["starred"] = 1 if is_starred else 0
                return
            idx = self.domain_to_idx.get(dom)
            if idx is not None:
                if status is not None:
                    self.status[idx] = STATUS_STR_TO_U8.get(status, STATUS_AVAILABLE)
                if is_starred is not None:
                    self.starred[idx] = 1 if is_starred else 0

    def delete_domains(self, domains: list):
        if not self.ready or not domains:
            return
        with self.lock:
            self._invalidate()
            for d in domains:
                dom = str(d).strip().lower()
                if dom in self.recent_map:
                    r = self.recent_map[dom]
                    r["status"] = STATUS_DELETED
                    r["starred"] = 0
                idx = self.domain_to_idx.get(dom)
                if idx is not None:
                    self.status[idx] = STATUS_DELETED
                    self.starred[idx] = 0

    # ------------------ 向量化检索与翻页缓存 ------------------

    def _match_recent_row(self, r, conds) -> bool:
        if r["status"] == STATUS_DELETED:
            return False
        if conds["only_starred"]:
            if r["starred"] != 1:
                return False
        elif conds["status_u8"] is not None:
            if r["status"] != conds["status_u8"]:
                return False

        if conds["mode_ids"] is not None:
            if r["mode_id"] not in conds["mode_ids"]:
                return False

        fl = r["flags"]
        if conds["req_flags"] and (fl & conds["req_flags"]) != conds["req_flags"]:
            return False
        if conds["req_any_flags"] and (fl & conds["req_any_flags"]) == 0:
            return False
        if conds["forbid_flags"] and (fl & conds["forbid_flags"]) != 0:
            return False

        if conds["tld_u8"] is not None and r["tld_u8"] != conds["tld_u8"]:
            return False
        if conds["exclude_mask"] and (r["char_mask"] & conds["exclude_mask"]) != 0:
            return False

        if conds["min_repeat"] and r["max_repeat"] < conds["min_repeat"]:
            return False
        if conds["min_seq"]:
            s_dir = conds["seq_dir"]
            if s_dir == "asc" and r["max_seq_asc"] < conds["min_seq"]:
                return False
            elif s_dir == "desc" and r["max_seq_desc"] < conds["min_seq"]:
                return False
            elif s_dir not in ("asc", "desc") and r["max_seq"] < conds["min_seq"]:
                return False

        if conds["pat_any_mask"] is not None:
            ok = (r["pat_mask"] & conds["pat_any_mask"]) != 0
            if not ok and conds["pat_extra_check"]:
                ok = conds["pat_extra_check"](r["mode_id"], r["raw_pats"])
            if not ok:
                return False
        elif conds["pat_substr"]:
            if conds["pat_substr"] not in r["raw_pats"]:
                return False

        slug = r["slug"]
        if conds["prefix"] and not slug.startswith(conds["prefix"]):
            return False
        if conds["suffix"] and not slug.endswith(conds["suffix"]):
            return False

        if conds["literal_sub"]:
            if conds["literal_sub"] not in r["domain"]:
                return False
        if conds["tpl_regex_compiled"]:
            if not conds["tpl_regex_compiled"].search(r["domain"]):
                return False
        return True

    def query(self, params, helpers: dict):
        """
        执行毫秒级内存检索，返回 (total_count, page_domains_list)
        helpers 需包含: resolve_candidate_modes, is_template_pattern, compile_template_for_search, parse_template
        """
        page = max(1, int(params.get("page", ["1"])[0]))
        limit = min(200, max(10, int(params.get("limit", ["50"])[0])))
        offset = (page - 1) * limit

        # 标准化缓存键
        cache_key = tuple(sorted((k, tuple(v)) for k, v in params.items() if k not in ("page", "limit")))

        with self.lock:
            if not self.ready:
                return None

            ver = self._mutation_ver
            cached = self._query_cache.get(cache_key)
            if cached is not None and cached[0] == ver:
                self._query_cache.move_to_end(cache_key)
                _, c_total, c_domains = cached
                if c_domains is not None:
                    return c_total, c_domains[offset: offset + limit]
                # 仅命中总数缓存，仍需切片（但省掉 count）
                skip_count = True
            else:
                skip_count = False

            # 解析所有筛选条件
            mode = params.get("mode", [""])[0]
            status_str = params.get("status", ["available"])[0]
            raw_search = params.get("q", [""])[0].strip()
            search_mode = params.get("search_mode", ["auto"])[0].strip().lower()
            has_vowel = params.get("has_vowel", ["0"])[0] == "1"
            exclude_rare = params.get("exclude_rare", ["0"])[0] == "1"
            prefix = params.get("prefix", [""])[0].strip().lower()
            suffix = params.get("suffix", [""])[0].strip().lower()
            exclude_chars = params.get("exclude_chars", [""])[0].strip()
            tld_str = params.get("tld", [""])[0].strip().lower()
            only_starred = params.get("starred", ["0"])[0] in ("1", "true") or status_str == "starred"

            status_u8 = None
            if not only_starred and status_str != "all":
                status_u8 = STATUS_STR_TO_U8.get(status_str, 255)

            # 位数与字符组成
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

            mode_ids = None
            req_flags = 0
            forbid_flags = 0

            if selected_lengths or not all_or_none:
                c_modes = helpers["resolve_candidate_modes"](selected_lengths, chk_letter, chk_digit, chk_hyphen)
                if c_modes:
                    mode_ids = {self.mode_to_id[m] for m in c_modes if m in self.mode_to_id}
                if chk_letter and chk_digit:
                    req_flags |= (FLAG_HAS_LETTER | FLAG_HAS_DIGIT)
                elif not chk_digit and (chk_letter or chk_hyphen):
                    forbid_flags |= FLAG_HAS_DIGIT
                elif not chk_letter and (chk_digit or chk_hyphen):
                    forbid_flags |= FLAG_HAS_LETTER

                if not chk_hyphen:
                    forbid_flags |= FLAG_HAS_HYPHEN
                elif not chk_letter and not chk_digit:
                    req_flags |= FLAG_HAS_HYPHEN
            elif mode and mode != "all":
                mid = self.mode_to_id.get(mode)
                mode_ids = {mid} if mid is not None else set()

            if has_vowel:
                req_flags |= FLAG_HAS_VOWEL
            if exclude_rare:
                req_flags |= FLAG_IS_CLEAN
            if params.get("pronounceable", ["0"])[0] == "1":
                req_flags |= FLAG_IS_PRONOUNCE

            semantic_str = params.get("semantic", [""])[0].strip().lower()
            req_any_flags = 0
            if semantic_str == "word":
                req_any_flags = FLAG_SEM_WORD
            elif semantic_str == "combo":
                req_any_flags = FLAG_SEM_COMBO
            elif semantic_str == "variant":
                req_any_flags = FLAG_SEM_VARIANT
            elif semantic_str in ("any", "all_sem", "worthy"):
                req_any_flags = FLAG_SEM_WORD | FLAG_SEM_COMBO | FLAG_SEM_VARIANT

            # 搜索与模板
            literal_sub = ""
            tpl_regex_compiled = None
            tpl_slots = None
            tpl_suffix = ""
            if raw_search:
                is_quoted = (raw_search.startswith('"') and raw_search.endswith('"')) or (raw_search.startswith("'") and raw_search.endswith("'"))
                if is_quoted:
                    literal_sub = raw_search[1:-1].strip().lower()
                    use_template = False
                elif search_mode == "template":
                    search_str = raw_search
                    use_template = True
                elif search_mode == "literal":
                    literal_sub = raw_search.lower()
                    use_template = False
                else:
                    use_template = helpers["is_template_pattern"](raw_search)
                    search_str = raw_search
                    if not use_template:
                        literal_sub = raw_search.lower()

                if use_template:
                    try:
                        t_info = helpers["compile_template_for_search"](search_str)
                        if t_info["candidate_modes"] and not selected_lengths and all_or_none:
                            t_mids = {self.mode_to_id[m] for m in t_info["candidate_modes"] if m in self.mode_to_id}
                            if mode_ids is None:
                                mode_ids = t_mids
                            else:
                                mode_ids = mode_ids.intersection(t_mids)
                        tpl_regex_compiled = re.compile(t_info["regex"], re.IGNORECASE)
                        s_clean = search_str.strip()
                        if "." in s_clean:
                            parts = s_clean.rsplit(".", 1)
                            s_clean = parts[0]
                            tpl_suffix = parts[1].lower() if parts[1] else "com"
                        tpl_slots, _ = helpers["parse_template"](s_clean)
                    except Exception:
                        literal_sub = search_str.lower()

            tld_u8 = TLD_COM if tld_str == "com" else (TLD_NET if tld_str == "net" else None)
            exclude_mask = compute_exclude_mask(exclude_chars) if exclude_chars else 0

            repeat_count = params.get("repeat_count", [""])[0].strip()
            min_repeat = int(repeat_count) if (repeat_count.isdigit() and int(repeat_count) >= 2) else 0

            seq_count = params.get("seq_count", [""])[0].strip()
            seq_dir = params.get("seq_dir", ["any"])[0].strip().lower()
            min_seq = int(seq_count) if (seq_count.isdigit() and int(seq_count) >= 2) else 0

            pattern = params.get("pattern", [""])[0].strip().lower()
            pat_any_mask = None
            pat_substr = ""
            pat_extra_check = None
            four_char_mids = {mid for m, mid in self.mode_to_id.items() if m.startswith("4")}

            if pattern:
                if pattern == "palindrome":
                    req_flags |= FLAG_IS_PALINDROME
                elif pattern == "pairs":
                    if 6 in selected_lengths and len(selected_lengths) == 1:
                        pat_any_mask = PAT_BITS["pairs"] | PAT_BITS["aaabbb"] | PAT_BITS["aabbcc"]
                    elif 5 in selected_lengths and len(selected_lengths) == 1:
                        pat_any_mask = PAT_BITS["pairs"] | PAT_BITS["aaabb"] | PAT_BITS["aabbb"]
                    elif 4 in selected_lengths and len(selected_lengths) == 1:
                        pat_any_mask = PAT_BITS["pairs"] | PAT_BITS["aabb"]
                    else:
                        pat_any_mask = PAT_BITS["pairs"] | PAT_BITS["aaabbb"] | PAT_BITS["aabbcc"]
                        pat_extra_check = lambda mid, rp: (mid in four_char_mids and "aabb" in rp)
                elif pattern == "alternating":
                    if 6 in selected_lengths and len(selected_lengths) == 1:
                        pat_any_mask = PAT_BITS["alternating"] | PAT_BITS["ababab"]
                    elif 5 in selected_lengths and len(selected_lengths) == 1:
                        pat_any_mask = PAT_BITS["alternating"] | PAT_BITS["ababa"]
                    elif 4 in selected_lengths and len(selected_lengths) == 1:
                        pat_any_mask = PAT_BITS["alternating"] | PAT_BITS["abab"]
                    else:
                        pat_any_mask = PAT_BITS["alternating"] | PAT_BITS["ababab"]
                        pat_extra_check = lambda mid, rp: (mid in four_char_mids and "abab" in rp)
                elif pattern == "twins":
                    pat_any_mask = PAT_BITS["twins"] | PAT_BITS["abcabc"]
                    if not selected_lengths:
                        six_mids = {self.mode_to_id[m] for m in helpers["resolve_candidate_modes"]([6], chk_letter, chk_digit, chk_hyphen) if m in self.mode_to_id}
                        mode_ids = six_mids if mode_ids is None else mode_ids.intersection(six_mids)
                elif pattern == "one_diff":
                    if 6 in selected_lengths and len(selected_lengths) == 1:
                        pat_any_mask = PAT_BITS["one_diff"] | PAT_BITS["aaaaab"] | PAT_BITS["baaaaa"]
                    elif 5 in selected_lengths and len(selected_lengths) == 1:
                        pat_any_mask = PAT_BITS["one_diff"] | PAT_BITS["aaaab"] | PAT_BITS["baaaa"]
                    elif 4 in selected_lengths and len(selected_lengths) == 1:
                        pat_any_mask = PAT_BITS["one_diff"] | PAT_BITS["aaab"] | PAT_BITS["baaa"]
                    else:
                        pat_any_mask = PAT_BITS["one_diff"]
                        pat_extra_check = lambda mid, rp: (mid in four_char_mids and ("aaab" in rp or "baaa" in rp))
                else:
                    if pattern in PAT_BITS:
                        pat_any_mask = PAT_BITS[pattern]
                    else:
                        pat_substr = pattern
                    if not selected_lengths:
                        t_l = 6 if pattern in ("aaabbb", "aabbcc", "ababab", "abcabc") else (5 if pattern in ("aaabb", "aabbb", "aabaa", "ababa") else (4 if pattern in ("abba", "aaab", "baaa") else 0))
                        if t_l:
                            l_mids = {self.mode_to_id[m] for m in helpers["resolve_candidate_modes"]([t_l], chk_letter, chk_digit, chk_hyphen) if m in self.mode_to_id}
                            mode_ids = l_mids if mode_ids is None else mode_ids.intersection(l_mids)

            conds = {
                "only_starred": only_starred,
                "status_u8": status_u8,
                "mode_ids": mode_ids,
                "req_flags": req_flags,
                "req_any_flags": req_any_flags,
                "forbid_flags": forbid_flags,
                "tld_u8": tld_u8,
                "exclude_mask": exclude_mask,
                "min_repeat": min_repeat,
                "min_seq": min_seq,
                "seq_dir": seq_dir,
                "pat_any_mask": pat_any_mask,
                "pat_substr": pat_substr,
                "pat_extra_check": pat_extra_check,
                "prefix": prefix,
                "suffix": suffix,
                "literal_sub": literal_sub,
                "tpl_regex_compiled": tpl_regex_compiled,
            }

            # 1. 先匹配热区 (recent_rows)
            recent_hits = []
            if self.recent_rows:
                for r in self.recent_rows:
                    if self._match_recent_row(r, conds):
                        recent_hits.append(r["domain"])

            # 2. 主数组向量化过滤
            n = self.count
            if n == 0:
                total_count = len(recent_hits)
                return total_count, recent_hits[offset: offset + limit]

            # 快速短路：mode_ids 为空集合
            if mode_ids is not None and len(mode_ids) == 0:
                total_count = len(recent_hits)
                return total_count, recent_hits[offset: offset + limit]

            # 构造布尔掩码（顺序按选择性从便宜到重排列，快速缩小）
            mask = (self.status != STATUS_DELETED)
            if only_starred:
                mask &= (self.starred == 1)
            elif status_u8 is not None:
                mask &= (self.status == status_u8)

            if tld_u8 is not None:
                mask &= (self.tld == tld_u8)

            if exclude_mask:
                mask &= ((self.char_mask & np.uint64(exclude_mask)) == 0)

            if req_flags:
                mask &= ((self.flags & req_flags) == req_flags)
            if req_any_flags:
                mask &= ((self.flags & req_any_flags) != 0)
            if forbid_flags:
                mask &= ((self.flags & forbid_flags) == 0)

            if min_repeat:
                mask &= (self.max_repeat >= min_repeat)

            if min_seq:
                if seq_dir == "asc":
                    mask &= (self.max_seq_asc >= min_seq)
                elif seq_dir == "desc":
                    mask &= (self.max_seq_desc >= min_seq)
                else:
                    mask &= (self.max_seq >= min_seq)

            if mode_ids is not None:
                if len(mode_ids) == 1:
                    only_mid = next(iter(mode_ids))
                    mask &= (self.mode_id == only_mid)
                else:
                    mask &= np.isin(self.mode_id, list(mode_ids))

            if pat_any_mask is not None:
                pm_hit = (self.pat_mask & pat_any_mask) != 0
                if pat_extra_check is not None:
                    if pattern == "pairs":
                        pm_hit |= (np.isin(self.mode_id, list(four_char_mids)) & ((self.pat_mask & PAT_BITS["aabb"]) != 0))
                    elif pattern == "alternating":
                        pm_hit |= (np.isin(self.mode_id, list(four_char_mids)) & ((self.pat_mask & PAT_BITS["abab"]) != 0))
                    elif pattern == "one_diff":
                        pm_hit |= (np.isin(self.mode_id, list(four_char_mids)) & ((self.pat_mask & (PAT_BITS["aaab"] | PAT_BITS["baaa"])) != 0))
                mask &= pm_hit
            elif pat_substr:
                # 极少见的自定义形态，退化在候选集上检查
                cand_idxs = np.flatnonzero(mask)
                keep = [i for i in cand_idxs if pat_substr in self.overflow_pats.get(int(i), "")]
                cand_idxs = np.array(keep, dtype=np.int64)
                mask = None

            # 向量化长度 + 槽位模板过滤 (e.g. VVVVV / LL888)
            if mask is not None and tpl_slots is not None:
                can_vec_slots = all(all(len(opt) == 1 for opt in slot) for slot in tpl_slots)
                t_len = len(tpl_slots)
                if can_vec_slots and t_len <= SLUG_WIDTH:
                    mask &= (self.slug_len == t_len)
                    if tpl_suffix == "com":
                        mask &= (self.tld == TLD_COM)
                    elif tpl_suffix == "net":
                        mask &= (self.tld == TLD_NET)
                    # 每个位置用 256 长度查表向量校验
                    cand_idxs = np.flatnonzero(mask)
                    if len(cand_idxs) > 0:
                        sub_bytes = self.slug_bytes[cand_idxs, :t_len]
                        slot_ok = np.ones(len(cand_idxs), dtype=bool)
                        for pos, slot in enumerate(tpl_slots):
                            lut = np.zeros(256, dtype=bool)
                            for ch in slot:
                                lut[ord(ch.lower())] = True
                                lut[ord(ch.upper())] = True
                            slot_ok &= lut[sub_bytes[:, pos]]
                        cand_idxs = cand_idxs[slot_ok]
                    if tpl_suffix and tpl_suffix not in ("com", "net"):
                        cand_idxs = np.array([i for i in cand_idxs if self.domains_list[int(i)].endswith("." + tpl_suffix)], dtype=np.int64)
                    mask = None
                    tpl_regex_compiled = None  # 已100%精准校验

            if mask is not None and prefix and len(prefix) <= SLUG_WIDTH:
                pb = np.frombuffer(prefix.encode("ascii", "ignore"), dtype=np.uint8)
                plen = len(pb)
                if plen > 0:
                    mask &= (self.slug_len >= plen)
                    cand_idxs = np.flatnonzero(mask)
                    if len(cand_idxs) > 0:
                        ok = np.all(self.slug_bytes[cand_idxs, :plen] == pb, axis=1)
                        cand_idxs = cand_idxs[ok]
                    mask = None
                    prefix = ""

            if mask is not None:
                cand_idxs = np.flatnonzero(mask)

            # 对剩余候选索引处理后缀/子串/复杂正则
            if suffix and len(cand_idxs) > 0:
                sb = suffix.encode("ascii", "ignore")
                slen_req = len(sb)
                if slen_req <= SLUG_WIDTH:
                    valid_len = self.slug_len[cand_idxs]
                    len_ok = (valid_len >= slen_req) & (valid_len <= SLUG_WIDTH)
                    fast_c = cand_idxs[len_ok]
                    if len(fast_c) > 0:
                        flens = self.slug_len[fast_c]
                        sb_u8 = np.frombuffer(sb, dtype=np.uint8)
                        ok = np.ones(len(fast_c), dtype=bool)
                        for k in range(slen_req):
                            ok &= (self.slug_bytes[fast_c, flens - slen_req + k] == sb_u8[k])
                        fast_c = fast_c[ok]
                    over_c = cand_idxs[valid_len > SLUG_WIDTH]
                    if len(over_c) > 0:
                        over_keep = [i for i in over_c if self.overflow_slugs.get(int(i), "").endswith(suffix)]
                        cand_idxs = np.concatenate([fast_c, np.array(over_keep, dtype=np.int64)])
                        cand_idxs.sort()
                    else:
                        cand_idxs = fast_c

            if prefix and len(cand_idxs) > 0:
                cand_idxs = np.array([i for i in cand_idxs if self.domains_list[int(i)].startswith(prefix)], dtype=np.int64)

            if literal_sub and len(cand_idxs) > 0:
                # 若子串不含 '.' 且长度 <= SLUG_WIDTH，可先在 ASCII byte 上做快速过滤；否则直接字符串包含
                dl = self.domains_list
                cand_idxs = np.array([i for i in cand_idxs if literal_sub in dl[int(i)]], dtype=np.int64)

            if tpl_regex_compiled is not None and len(cand_idxs) > 0:
                dl = self.domains_list
                cand_idxs = np.array([i for i in cand_idxs if tpl_regex_compiled.search(dl[int(i)])], dtype=np.int64)

            total_count = len(recent_hits) + len(cand_idxs)

            # 小结果集 (<= 5000 条) 全量缓存在内存，后续翻页 0.1ms 秒出
            if total_count <= 5000:
                all_doms = recent_hits + [self.domains_list[int(i)] for i in cand_idxs]
                self._cache_put(cache_key, ver, total_count, all_doms)
                return total_count, all_doms[offset: offset + limit]

            # 大结果集只缓存 total_count，并按 offset 切片取当前页的 limit 个域名
            self._cache_put(cache_key, ver, total_count, None)

            r_len = len(recent_hits)
            if offset < r_len:
                page_doms = recent_hits[offset: offset + limit]
                need = limit - len(page_doms)
                if need > 0:
                    page_doms.extend(self.domains_list[int(i)] for i in cand_idxs[:need])
            else:
                m_off = offset - r_len
                page_doms = [self.domains_list[int(i)] for i in cand_idxs[m_off: m_off + limit]]

            return total_count, page_doms

    def _cache_put(self, key, ver, total_count, all_doms):
        self._query_cache[key] = (ver, total_count, all_doms)
        self._query_cache.move_to_end(key)
        while len(self._query_cache) > 128:
            self._query_cache.popitem(last=False)

    def build_bloom_bytes(self, target_mode: str = ""):
        """
        基于内存索引急速构建标准二进制布隆过滤器 (格式: b'BLMF' + uint64 m_bits + uint32 k_hashes + bitset)
        仅收录 status 为 available / purchased 的本地资产，返回 (bytes_payload, item_count, ver)
        """
        with self.lock:
            if not self.ready:
                return None
            ver = self._mutation_ver
            mask = (self.status == STATUS_AVAILABLE) | (self.status == STATUS_PURCHASED)
            if target_mode and target_mode != "all" and not target_mode.startswith("tpl:"):
                mid = self.mode_to_id.get(target_mode)
                if mid is None:
                    doms = []
                else:
                    mask &= (self.mode_id == mid)
                    idxs = np.flatnonzero(mask)
                    doms = [self.domains_list[int(i)] for i in idxs]
            else:
                idxs = np.flatnonzero(mask)
                doms = [self.domains_list[int(i)] for i in idxs]

            for r in self.recent_rows:
                if r["status"] in (STATUS_AVAILABLE, STATUS_PURCHASED):
                    if not target_mode or target_mode == "all" or target_mode.startswith("tpl:") or self.id_to_mode[r["mode_id"]] == target_mode:
                        doms.append(r["domain"])

        payload = build_bloom_from_domains(doms)
        return payload, len(doms), ver

    def build_mode_index_array(self, target_mode: str, length: int, use_letters: bool, use_digits: bool, use_hyphen: bool, suffix: str):
        """
        将指定 mode + suffix 的所有本地已收录域名极速转换为全局数学下标 sorted uint64 数组
        (支持从 [start_idx, end_idx) 瞬间切出 100KB 级精确分片位图)
        """
        with self.lock:
            if not self.ready:
                return None
            ver = self._mutation_ver
            mid = self.mode_to_id.get(target_mode)
            if mid is None:
                return np.array([], dtype=np.int64), ver

            mask = ((self.status == STATUS_AVAILABLE) | (self.status == STATUS_PURCHASED)) & (self.mode_id == mid)
            if suffix == "com":
                mask &= (self.tld == TLD_COM)
            elif suffix == "net":
                mask &= (self.tld == TLD_NET)

            idxs = np.flatnonzero(mask)
            # 收集 recent_rows 中的新域名
            recent_doms = []
            for r in self.recent_rows:
                if r["status"] in (STATUS_AVAILABLE, STATUS_PURCHASED) and r["mode_id"] == mid:
                    if (suffix == "com" and r["tld_u8"] == TLD_COM) or (suffix == "net" and r["tld_u8"] == TLD_NET) or (suffix not in ("com", "net")):
                        recent_doms.append(r["slug"])

            # 纯字母 / 纯数字 / 混合 (无连字符) 走 NumPy 向量化转换，千万行仅 ~0.15s
            if not use_hyphen and length <= SLUG_WIDTH and len(idxs) > 0:
                valid_len = idxs[self.slug_len[idxs] == length]
                if len(valid_len) > 0:
                    mat = self.slug_bytes[valid_len, :length].astype(np.int64)
                    if use_letters and not use_digits:
                        # 'a'=97..122 -> 0..25
                        ok = np.all((mat >= 97) & (mat <= 122), axis=1)
                        mat = mat[ok] - 97
                        base = 26
                    elif use_digits and not use_letters:
                        # '0'=48..57 -> 0..9
                        ok = np.all((mat >= 48) & (mat <= 57), axis=1)
                        mat = mat[ok] - 48
                        base = 10
                    else:
                        # mix: a-z -> 0..25, 0-9 -> 26..35
                        is_l = (mat >= 97) & (mat <= 122)
                        is_d = (mat >= 48) & (mat <= 57)
                        ok = np.all(is_l | is_d, axis=1)
                        mat = mat[ok]
                        is_l = is_l[ok]
                        mat = np.where(is_l, mat - 97, mat - 48 + 26)
                        base = 36

                    g_idxs = np.zeros(len(mat), dtype=np.int64)
                    for col in range(length):
                        g_idxs = g_idxs * base + mat[:, col]
                else:
                    g_idxs = np.array([], dtype=np.int64)

                if recent_doms:
                    extra = [slug_to_domain_index(s, length, use_letters, use_digits, False) for s in recent_doms]
                    extra = [x for x in extra if x is not None]
                    if extra:
                        g_idxs = np.concatenate([g_idxs, np.array(extra, dtype=np.int64)])
                return g_idxs, ver

            # 含连字符兜底转换
            doms = [self.domains_list[int(i)].split(".")[0] for i in idxs] + recent_doms
            arr = [slug_to_domain_index(s, length, use_letters, use_digits, use_hyphen) for s in doms]
            arr = [x for x in arr if x is not None]
            return np.array(arr, dtype=np.int64), ver


def slug_to_domain_index(slug: str, length: int, use_letters: bool, use_digits: bool, use_hyphen: bool):
    """将域名主体逆向映射为 scanner.generate_domain 对应的全局索引"""
    if len(slug) != length:
        return None
    chars = ""
    if use_letters:
        chars += "abcdefghijklmnopqrstuvwxyz"
    if use_digits:
        chars += "0123456789"
    if not chars:
        return None
    pool_len = len(chars)
    char_map = {ch: i for i, ch in enumerate(chars)}

    if use_hyphen:
        if length < 3:
            return None
        pos = slug.find("-")
        if pos <= 0 or pos >= length - 1 or slug.count("-") != 1:
            return None
        clean = slug[:pos] + slug[pos + 1:]
        char_idx = 0
        for ch in clean:
            v = char_map.get(ch)
            if v is None:
                return None
            char_idx = char_idx * pool_len + v
        return char_idx * (length - 2) + (pos - 1)
    else:
        idx = 0
        for ch in slug:
            v = char_map.get(ch)
            if v is None:
                return None
            idx = idx * pool_len + v
        return idx


def build_shard_bitmap_bytes(global_idxs, start_idx: int, end_idx: int) -> bytes:
    """将全局下标数组切出 [start_idx, end_idx) 精确 1-bit 位图 (b'BMAP' + uint64 start + uint64 count + bitset)"""
    count = max(0, end_idx - start_idx)
    header = struct.pack("<4sQQ", b"BMAP", start_idx, count)
    if count == 0:
        return header
    byte_len = (count + 7) // 8
    if HAS_NUMPY and isinstance(global_idxs, np.ndarray):
        sub = global_idxs[(global_idxs >= start_idx) & (global_idxs < end_idx)] - start_idx
        u8 = np.zeros(byte_len, dtype=np.uint8)
        if len(sub) > 0:
            np.bitwise_or.at(u8, sub >> 3, np.uint8(1) << (sub & 7))
        return header + u8.tobytes()

    ba = bytearray(byte_len)
    for g in global_idxs:
        if start_idx <= g < end_idx:
            rel = g - start_idx
            ba[rel >> 3] |= (1 << (rel & 7))
    return header + bytes(ba)


def build_bloom_from_domains(domains_list) -> bytes:
    """将域名列表编码为 BLMF 二进制布隆过滤器 (16 bits/item, k=11, 误判率 < 0.05%)"""
    n = len(domains_list)
    k_hashes = 11
    m_bits = max(65536, n * 16)
    m_bits = ((m_bits + 7) // 8) * 8
    header = struct.pack("<4sQI", b"BLMF", m_bits, k_hashes)

    if n == 0:
        return header + bytes(m_bits // 8)

    b2 = hashlib.blake2b
    unpack_2q = struct.Struct("<QQ").unpack

    if HAS_NUMPY:
        u8 = np.zeros(m_bits // 8, dtype=np.uint8)
        batch_sz = 200000
        for start in range(0, n, batch_sz):
            chunk = domains_list[start:start + batch_sz]
            cnt = len(chunk)
            arr = np.fromiter(
                (x for d in chunk for x in unpack_2q(b2(d.encode("ascii", "ignore"), digest_size=16).digest())),
                dtype=np.uint64,
                count=cnt * 2
            ).reshape(cnt, 2)
            h1 = arr[:, 0]
            h2 = arr[:, 1]
            for i in range(k_hashes):
                bits = (h1 + np.uint64(i) * h2) % np.uint64(m_bits)
                np.bitwise_or.at(u8, bits >> np.uint64(3), np.uint8(1) << (bits & np.uint64(7)))
        return header + u8.tobytes()

    ba = bytearray(m_bits // 8)
    for d in domains_list:
        h1, h2 = unpack_2q(b2(d.encode("ascii", "ignore"), digest_size=16).digest())
        for i in range(k_hashes):
            bit = (h1 + i * h2) % m_bits
            ba[bit >> 3] |= (1 << (bit & 7))
    return header + bytes(ba)

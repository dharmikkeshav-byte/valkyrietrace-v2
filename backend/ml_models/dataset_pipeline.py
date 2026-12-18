"""Reproducible dataset loading, validation, deduplication, and leakage-safe splitting for PE ML."""
from __future__ import annotations

import csv
import hashlib
import json
import logging
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import numpy as np

logger = logging.getLogger("valkyrie.ml.dataset")

PE_FEATURE_NAMES: List[str] = [
    "size_kb",
    "vsize_kb",
    "entropy",
    "section_count",
    "import_dll_count",
    "import_func_count",
    "export_count",
    "is_dll",
    "is_driver",
    "is_packed",
    "has_debug",
    "has_relocations",
    "has_resources",
    "has_signature",
    "has_tls",
    "max_section_entropy",
    "min_section_entropy",
    "mean_section_entropy",
    "rwx_section_count",
    "zero_raw_section_count",
    "high_entropy_section_count",
    "suspicious_api_count",
    "has_network_apis",
    "has_inject_apis",
    "has_crypto_apis",
    "has_evasion_apis",
    "has_persistence_apis",
    "overlay_ratio",
]

NETWORK_APIS = {
    "InternetOpenA", "InternetOpenW", "InternetConnectA", "InternetConnectW",
    "InternetReadFile", "HttpSendRequestA", "HttpSendRequestW",
    "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest",
    "URLDownloadToFileA", "URLDownloadToFileW", "WSAStartup", "connect", "send", "recv",
}
INJECT_APIS = {
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
    "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
    "NtCreateThreadEx", "QueueUserAPC", "NtUnmapViewOfSection",
    "SetThreadContext", "ResumeThread",
}
CRYPTO_APIS = {
    "CryptEncrypt", "CryptDecrypt", "CryptAcquireContextA", "CryptAcquireContextW",
    "BCryptEncrypt", "BCryptDecrypt", "CryptGenRandom",
}
EVASION_APIS = {
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
    "GetTickCount", "GetTickCount64", "QueryPerformanceCounter", "Sleep",
    "AdjustTokenPrivileges", "OpenProcessToken",
}
PERSISTENCE_APIS = {
    "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW",
    "OpenSCManagerA", "OpenSCManagerW", "CreateServiceA", "CreateServiceW",
}

ALL_TRACKED_APIS = NETWORK_APIS | INJECT_APIS | CRYPTO_APIS | EVASION_APIS | PERSISTENCE_APIS

KNOWN_PACKER_SECTION_NAMES = {
    "UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".pebundle",
    "Themida", ".themida", ".vmp0", ".vmp1", ".vmp2",
    ".enigma1", ".enigma2", ".petite", ".nsp0", ".nsp1",
    ".mpress1", ".mpress2", ".RLPack", ".boom", ".y0da",
}


def featurize_pe_static(static: Dict[str, Any]) -> List[float]:
    """Extract the 28-feature PE vector from static_engine output."""
    pe = static.get("pe") or {}
    sections = pe.get("sections") or []
    raw_ent = static.get("entropy")
    eff_ent = float(raw_ent) if raw_ent is not None else 0.0
    sec_ents = [float(s.get("entropy", 0.0)) for s in sections]

    imported_apis: set[str] = set()
    for entry in pe.get("imports") or []:
        for fn in entry.get("functions") or []:
            imported_apis.add(fn)

    tracked_hits = imported_apis & ALL_TRACKED_APIS
    size_bytes = max(0, int(static.get("size_bytes", 0) or 0))
    overlay_bytes = max(0, int(pe.get("overlay_size", 0) or 0))
    overlay_ratio = (overlay_bytes / size_bytes) if size_bytes > 0 else 0.0

    rwx_count = sum(1 for s in sections if s.get("rwx"))
    zero_raw = sum(
        1 for s in sections
        if int(s.get("raw_size", 0) or 0) == 0 and int(s.get("virtual_size", 0) or 0) > 0
    )
    hi_ent = sum(1 for e in sec_ents if e >= 7.0)

    return [
        float(size_bytes) / 1024.0,
        float(pe.get("size_of_image", 0) or sum(int(s.get("virtual_size", 0) or 0) for s in sections)) / 1024.0,
        eff_ent,
        float(len(sections)),
        float(pe.get("import_dll_count", 0) or 0),
        float(pe.get("import_func_count", 0) or 0),
        float(len(pe.get("exports") or [])),
        float(1 if pe.get("is_dll") else 0),
        float(1 if pe.get("is_driver") else 0),
        float(1 if static.get("packer_hints") else 0),
        float(1 if pe.get("has_debug") else 0),
        float(1 if pe.get("has_relocations") else 0),
        float(1 if pe.get("has_resources") else 0),
        float(1 if pe.get("has_signature") else 0),
        float(1 if pe.get("has_tls") else 0),
        float(max(sec_ents, default=eff_ent)),
        float(min(sec_ents, default=eff_ent)),
        float(sum(sec_ents) / len(sec_ents)) if sec_ents else eff_ent,
        float(rwx_count),
        float(zero_raw),
        float(hi_ent),
        float(len(tracked_hits)),
        float(1 if imported_apis & NETWORK_APIS else 0),
        float(1 if imported_apis & INJECT_APIS else 0),
        float(1 if imported_apis & CRYPTO_APIS else 0),
        float(1 if imported_apis & EVASION_APIS else 0),
        float(1 if imported_apis & PERSISTENCE_APIS else 0),
        float(round(overlay_ratio, 6)),
    ]


def _estimate_ember_entropy(rec: Dict[str, Any]) -> float:
    strings = rec.get("strings") or {}
    if isinstance(strings.get("entropy"), (int, float)):
        return float(strings["entropy"])
    sec_list = (rec.get("section") or {}).get("sections") or []
    ents = [float(s["entropy"]) for s in sec_list if isinstance(s.get("entropy"), (int, float))]
    return float(sum(ents) / len(ents)) if ents else 0.0


def featurize_ember_record(rec: Dict[str, Any]) -> List[float]:
    """Map an EMBER 2018/2024 JSONL record onto the exact PE_FEATURE_NAMES schema."""
    general = rec.get("general") or {}
    header = rec.get("header") or {}
    coff = header.get("coff") or {}
    opt = header.get("optional") or {}
    sec_obj = rec.get("section") or {}
    sections = sec_obj.get("sections") or []
    imports = rec.get("imports") or {}
    exports = rec.get("exports") or []
    dds = rec.get("datadirectories") or []

    sec_ents = [float(s.get("entropy", 0.0) or 0.0) for s in sections]
    eff_ent = _estimate_ember_entropy(rec)

    imported_apis: set[str] = set()
    dll_count = len(imports) if isinstance(imports, dict) else 0
    func_count = 0
    if isinstance(imports, dict):
        for funcs in imports.values():
            if isinstance(funcs, list):
                func_count += len(funcs)
                for fn in funcs:
                    if isinstance(fn, str):
                        imported_apis.add(fn)

    if int(general.get("imports", 0) or 0) > func_count:
        func_count = int(general.get("imports", 0))

    coff_chars = coff.get("characteristics") or []
    coff_set = {str(c).upper() for c in coff_chars} if isinstance(coff_chars, list) else set()
    is_dll = 1 if ("DLL" in coff_set or "IMAGE_FILE_DLL" in coff_set) else 0
    subsystem = str(opt.get("subsystem", "")).upper()
    is_driver = 1 if "NATIVE" in subsystem else 0

    rwx_count = 0
    zero_raw = 0
    packer_hit = 0
    total_raw_sec = 0
    for s in sections:
        props = {str(p).upper() for p in (s.get("props") or [])}
        if ("MEM_EXECUTE" in props and "MEM_WRITE" in props) or (
            "IMAGE_SCN_MEM_EXECUTE" in props and "IMAGE_SCN_MEM_WRITE" in props
        ):
            rwx_count += 1
        raw_sz = int(s.get("size", 0) or 0)
        v_sz = int(s.get("vsize", 0) or 0)
        total_raw_sec += raw_sz
        if raw_sz == 0 and v_sz > 0:
            zero_raw += 1
        sname = str(s.get("name", ""))
        if sname in KNOWN_PACKER_SECTION_NAMES or (float(s.get("entropy", 0.0) or 0.0) >= 7.2 and raw_sz > 4096):
            packer_hit = 1

    has_sec_dir = any(
        isinstance(d, dict) and str(d.get("name", "")).upper() in ("CERTIFICATE_TABLE", "SECURITY")
        and int(d.get("size", 0) or 0) > 0
        for d in dds
    )
    size_bytes = max(0, int(general.get("size", 0) or 0))
    vsize_bytes = max(0, int(general.get("vsize", 0) or 0))
    overlay_est = max(0, size_bytes - total_raw_sec) if (size_bytes > 0 and total_raw_sec > 0 and size_bytes > total_raw_sec + 4096) else 0
    overlay_ratio = (overlay_est / size_bytes) if size_bytes > 0 else 0.0

    tracked_hits = imported_apis & ALL_TRACKED_APIS

    return [
        float(size_bytes) / 1024.0,
        float(vsize_bytes) / 1024.0,
        eff_ent,
        float(len(sections)),
        float(dll_count),
        float(func_count),
        float(len(exports) if isinstance(exports, list) else int(general.get("exports", 0) or 0)),
        float(is_dll),
        float(is_driver),
        float(packer_hit),
        float(1 if general.get("has_debug") else 0),
        float(1 if general.get("has_relocations") else 0),
        float(1 if general.get("has_resources") else 0),
        float(1 if (general.get("has_signature") or has_sec_dir) else 0),
        float(1 if general.get("has_tls") else 0),
        float(max(sec_ents, default=eff_ent)),
        float(min(sec_ents, default=eff_ent)),
        float(sum(sec_ents) / len(sec_ents)) if sec_ents else eff_ent,
        float(rwx_count),
        float(zero_raw),
        float(sum(1 for e in sec_ents if e >= 7.0)),
        float(len(tracked_hits)),
        float(1 if imported_apis & NETWORK_APIS else 0),
        float(1 if imported_apis & INJECT_APIS else 0),
        float(1 if imported_apis & CRYPTO_APIS else 0),
        float(1 if imported_apis & EVASION_APIS else 0),
        float(1 if imported_apis & PERSISTENCE_APIS else 0),
        float(round(overlay_ratio, 6)),
    ]


class PreparedDataset:
    """Container for cleaned, deduplicated ML dataset with metadata for leakage-safe splits."""

    def __init__(
        self,
        X: np.ndarray,
        y: np.ndarray,
        *,
        feature_names: List[str],
        sha256: List[str],
        families: List[str],
        timestamps: List[str],
        splits: List[str],
        source: str,
        stats: Dict[str, Any],
    ):
        self.X = X
        self.y = y
        self.feature_names = feature_names
        self.sha256 = sha256
        self.families = families
        self.timestamps = timestamps
        self.splits = splits
        self.source = source
        self.stats = stats


def _clean_records(
    rows: List[List[float]],
    labels: List[int],
    sha256: List[str],
    families: List[str],
    timestamps: List[str],
    splits: List[str],
    *,
    source: str,
    raw_count: int,
    dropped_unlabeled: int,
    feature_names: List[str],
) -> PreparedDataset:
    """Verify binary labels, deduplicate by SHA-256 and feature vector hash, and sanitize NaNs."""
    seen_sha: set[str] = set()
    seen_vec: set[str] = set()
    clean_rows: List[List[float]] = []
    clean_y: List[int] = []
    clean_sha: List[str] = []
    clean_fam: List[str] = []
    clean_ts: List[str] = []
    clean_split: List[str] = []
    duplicates_removed = 0

    for idx, (vec, lbl) in enumerate(zip(rows, labels)):
        if lbl not in (0, 1):
            continue
        sha = (sha256[idx] or "").strip().lower()
        if sha and sha in seen_sha:
            duplicates_removed += 1
            continue

        arr = [0.0 if (v is None or not np.isfinite(float(v))) else float(v) for v in vec]
        vec_key = hashlib.sha1(np.asarray(arr, dtype=np.float64).tobytes()).hexdigest()
        if sha:
            seen_sha.add(sha)
        elif vec_key in seen_vec:
            duplicates_removed += 1
            continue
        seen_vec.add(vec_key)

        clean_rows.append(arr)
        clean_y.append(int(lbl))
        clean_sha.append(sha)
        clean_fam.append((families[idx] or "").strip().lower())
        clean_ts.append((timestamps[idx] or "").strip())
        clean_split.append((splits[idx] or "").strip().lower())

    X = np.asarray(clean_rows, dtype=np.float64)
    y = np.asarray(clean_y, dtype=np.int64)
    pos = int(np.sum(y == 1)) if len(y) else 0
    neg = int(np.sum(y == 0)) if len(y) else 0

    stats = {
        "source": source,
        "raw_records": raw_count,
        "dropped_unlabeled": dropped_unlabeled,
        "duplicates_removed": duplicates_removed,
        "final_samples": int(len(y)),
        "benign_count": neg,
        "malicious_count": pos,
        "positive_rate": round(pos / max(1, len(y)), 4),
    }
    return PreparedDataset(
        X, y,
        feature_names=feature_names,
        sha256=clean_sha,
        families=clean_fam,
        timestamps=clean_ts,
        splits=clean_split,
        source=source,
        stats=stats,
    )


def load_ember_jsonl(paths: Sequence[Path], max_samples: Optional[int] = None) -> PreparedDataset:
    """Load EMBER 2018/2024 JSONL feature files, verifying labels and removing duplicates."""
    rows: List[List[float]] = []
    labels: List[int] = []
    sha256: List[str] = []
    families: List[str] = []
    timestamps: List[str] = []
    splits: List[str] = []
    raw_count = 0
    dropped_unlabeled = 0

    for p in paths:
        split_hint = "test" if "test" in p.name.lower() else "train"
        with open(p, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                raw_count += 1
                rec = json.loads(line)
                lbl = rec.get("label")
                if lbl not in (0, 1):
                    dropped_unlabeled += 1
                    continue
                rows.append(featurize_ember_record(rec))
                labels.append(int(lbl))
                sha256.append(str(rec.get("sha256") or ""))
                families.append(str(rec.get("avclass") or rec.get("family") or ""))
                timestamps.append(str(rec.get("appeared") or ""))
                splits.append(str(rec.get("split") or split_hint))
                if max_samples and len(rows) >= max_samples:
                    break
        if max_samples and len(rows) >= max_samples:
            break

    return _clean_records(
        rows, labels, sha256, families, timestamps, splits,
        source="ember_jsonl",
        raw_count=raw_count,
        dropped_unlabeled=dropped_unlabeled,
        feature_names=list(PE_FEATURE_NAMES),
    )


def load_csv_dataset(csv_path: Path, label_col: str = "label") -> PreparedDataset:
    """Load a labeled CSV dataset (matching PE_FEATURE_NAMES or arbitrary numeric feature columns)."""
    rows: List[List[float]] = []
    labels: List[int] = []
    sha256: List[str] = []
    families: List[str] = []
    timestamps: List[str] = []
    splits: List[str] = []
    raw_count = 0
    dropped_unlabeled = 0

    meta_cols = {label_col, "sha256", "md5", "sha1", "family", "avclass", "appeared", "timestamp", "split", "filename"}

    with open(csv_path, "r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames or label_col not in reader.fieldnames:
            raise ValueError(f"CSV {csv_path} missing required label column '{label_col}'")

        if all(f in reader.fieldnames for f in PE_FEATURE_NAMES):
            feat_cols = list(PE_FEATURE_NAMES)
        else:
            feat_cols = [c for c in reader.fieldnames if c not in meta_cols]

        for rec in reader:
            raw_count += 1
            raw_lbl = rec.get(label_col)
            try:
                lbl = int(float(raw_lbl)) if raw_lbl not in (None, "") else -1
            except ValueError:
                lbl = -1
            if lbl not in (0, 1):
                dropped_unlabeled += 1
                continue

            vec: List[float] = []
            for c in feat_cols:
                val = rec.get(c)
                try:
                    vec.append(float(val) if val not in (None, "", "nan", "NaN") else float("nan"))
                except ValueError:
                    vec.append(float("nan"))
            rows.append(vec)
            labels.append(lbl)
            sha256.append(str(rec.get("sha256") or ""))
            families.append(str(rec.get("family") or rec.get("avclass") or ""))
            timestamps.append(str(rec.get("appeared") or rec.get("timestamp") or ""))
            splits.append(str(rec.get("split") or ""))

    return _clean_records(
        rows, labels, sha256, families, timestamps, splits,
        source=f"csv:{csv_path.name}",
        raw_count=raw_count,
        dropped_unlabeled=dropped_unlabeled,
        feature_names=feat_cols,
    )


def load_pe_corpus_dir(corpus_dir: Path) -> PreparedDataset:
    """Extract PE_FEATURE_NAMES from a local directory with benign/ and malicious/ PE subdirectories."""
    from analyzers import static_engine

    rows: List[List[float]] = []
    labels: List[int] = []
    sha256: List[str] = []
    families: List[str] = []
    timestamps: List[str] = []
    splits: List[str] = []
    raw_count = 0
    dropped = 0

    for sub_name, lbl in (("benign", 0), ("malicious", 1)):
        sub = corpus_dir / sub_name
        if not sub.exists():
            continue
        for p in sorted(sub.rglob("*")):
            if not p.is_file():
                continue
            raw_count += 1
            st = static_engine.analyze(p)
            if not (st.get("pe") or {}).get("is_pe"):
                dropped += 1
                continue
            rows.append(featurize_pe_static(st))
            labels.append(lbl)
            sha256.append((st.get("hashes") or {}).get("sha256", ""))
            # Use immediate subfolder under benign/ or malicious/ as family group when present
            rel_parts = p.relative_to(sub).parts
            fam = rel_parts[0] if len(rel_parts) > 1 else ""
            families.append(fam)
            ts = str((st.get("pe") or {}).get("timestamp") or "")
            timestamps.append(ts)
            splits.append("")

    return _clean_records(
        rows, labels, sha256, families, timestamps, splits,
        source=f"pe_corpus:{corpus_dir.name}",
        raw_count=raw_count,
        dropped_unlabeled=dropped,
        feature_names=list(PE_FEATURE_NAMES),
    )


def split_dataset(
    ds: PreparedDataset,
    *,
    test_size: float = 0.20,
    val_size: float = 0.15,
    seed: int = 42,
) -> Dict[str, Any]:
    """Leakage-resistant train / validation / test split.

    Priority:
      1) Explicit dataset-provided 'train'/'test' split (e.g., EMBER temporal split).
      2) Time-ordered split if timestamps are populated for >=80% of samples.
      3) Family-aware StratifiedGroupKFold / GroupShuffleSplit if family labels exist.
      4) Stratified random split (after SHA-256 & vector deduplication).
    """
    from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold, StratifiedShuffleSplit

    n = len(ds.y)
    if n < 20:
        raise ValueError(f"Dataset too small to split ({n} samples; need >= 20)")

    idx_all = np.arange(n)
    has_explicit_test = any(s == "test" for s in ds.splits) and any(s == "train" for s in ds.splits)

    split_strategy = "stratified_random"
    if has_explicit_test:
        test_mask = np.array([s == "test" for s in ds.splits])
        test_idx = idx_all[test_mask]
        trainval_idx = idx_all[~test_mask]
        split_strategy = "explicit_temporal_split"
    else:
        populated_ts = sum(1 for t in ds.timestamps if t)
        if populated_ts >= int(0.8 * n) and len(set(ds.timestamps)) >= 4:
            order = np.argsort(np.array(ds.timestamps))
            cut = int(round((1.0 - test_size) * n))
            trainval_idx = order[:cut]
            test_idx = order[cut:]
            split_strategy = "time_ordered"
        else:
            populated_fam = [f for f in ds.families if f]
            if len(populated_fam) >= int(0.5 * n) and len(set(populated_fam)) >= 5:
                groups = np.array([f if f else f"anon_{i}" for i, f in enumerate(ds.families)])
                n_splits_test = max(2, min(len(set(populated_fam)), int(round(1.0 / max(0.05, test_size)))))
                pos_g = {g for g, yv in zip(groups, ds.y) if yv == 1}
                neg_g = {g for g, yv in zip(groups, ds.y) if yv == 0}
                if min(len(pos_g), len(neg_g)) >= 2:
                    sgkf = StratifiedGroupKFold(n_splits=min(n_splits_test, len(pos_g), len(neg_g)))
                    trainval_idx, test_idx = next(sgkf.split(ds.X, ds.y, groups=groups))
                else:
                    gss = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
                    trainval_idx, test_idx = next(gss.split(ds.X, ds.y, groups=groups))
                split_strategy = "family_group_isolated"
            else:
                sss = StratifiedShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
                trainval_idx, test_idx = next(sss.split(ds.X, ds.y))
                split_strategy = "stratified_deduplicated"

    # Split trainval into train and validation (preserving family groups if present)
    rel_val = val_size / max(0.05, 1.0 - test_size)
    rel_val = min(0.35, max(0.10, rel_val))
    tv_fams = [ds.families[i] for i in trainval_idx]
    if sum(1 for f in tv_fams if f) >= int(0.5 * len(trainval_idx)) and len(set(tv_fams)) >= 4:
        tv_groups = np.array([f if f else f"anon_{i}" for i, f in zip(trainval_idx, tv_fams)])
        tv_y = ds.y[trainval_idx]
        pos_tv = {g for g, yv in zip(tv_groups, tv_y) if yv == 1}
        neg_tv = {g for g, yv in zip(tv_groups, tv_y) if yv == 0}
        if min(len(pos_tv), len(neg_tv)) >= 2:
            n_splits_val = max(2, min(len(pos_tv), len(neg_tv), int(round(1.0 / rel_val))))
            sgkf_val = StratifiedGroupKFold(n_splits=n_splits_val)
            tr_rel, val_rel = next(sgkf_val.split(ds.X[trainval_idx], tv_y, groups=tv_groups))
        else:
            gss_val = GroupShuffleSplit(n_splits=1, test_size=rel_val, random_state=seed + 1)
            tr_rel, val_rel = next(gss_val.split(ds.X[trainval_idx], tv_y, groups=tv_groups))
    else:
        sss_val = StratifiedShuffleSplit(n_splits=1, test_size=rel_val, random_state=seed + 1)
        tr_rel, val_rel = next(sss_val.split(ds.X[trainval_idx], ds.y[trainval_idx]))

    train_idx = trainval_idx[tr_rel]
    val_idx = trainval_idx[val_rel]

    return {
        "strategy": split_strategy,
        "train_idx": train_idx,
        "val_idx": val_idx,
        "test_idx": test_idx,
        "X_train": ds.X[train_idx],
        "y_train": ds.y[train_idx],
        "X_val": ds.X[val_idx],
        "y_val": ds.y[val_idx],
        "X_test": ds.X[test_idx],
        "y_test": ds.y[test_idx],
    }

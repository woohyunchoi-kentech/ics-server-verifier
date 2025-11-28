#!/usr/bin/env python3
"""
IPP Trace Comparator - 클라이언트/서버 IPP 트레이스 비교 도구

클라이언트와 서버의 IPP 라운드별 트레이스를 비교하여
분기점(divergence point)을 찾고 리포트를 생성합니다.
"""

import json
import os
from datetime import datetime
from typing import Dict, Any, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum


class DivergenceType(str, Enum):
    NONE = "none"
    L_MISMATCH = "L_mismatch"
    R_MISMATCH = "R_mismatch"
    W_MISMATCH = "w_mismatch"
    W_INV_MISMATCH = "w_inv_mismatch"
    P_OLD_MISMATCH = "P_old_mismatch"
    P_NEW_MISMATCH = "P_new_mismatch"
    FINAL_P_MISMATCH = "final_P_mismatch"
    FINAL_A_MISMATCH = "final_a_mismatch"
    FINAL_B_MISMATCH = "final_b_mismatch"
    ROUND_COUNT_MISMATCH = "round_count_mismatch"


@dataclass
class ComparisonResult:
    match: bool
    divergence_round: Optional[int]
    divergence_type: DivergenceType
    client_value: Optional[str]
    server_value: Optional[str]
    details: Dict[str, Any]


def normalize_hex(hex_str: str) -> str:
    """Normalize hex string for comparison (uppercase, no 0x prefix)"""
    if hex_str is None:
        return ""
    return hex_str.replace("0x", "").upper().strip()


def compare_hex_values(client_val: str, server_val: str) -> bool:
    """Compare two hex values (case-insensitive)"""
    return normalize_hex(client_val) == normalize_hex(server_val)


def compare_round(client_round: Dict[str, Any], server_round: Dict[str, Any], round_idx: int) -> ComparisonResult:
    """Compare a single round between client and server

    Note: Client may only provide L/R values. w, w_inv, P_old, P_new are optional
    since they are deterministically derived from L/R via Fiat-Shamir.
    If L and R match, the derived values will also match.
    """

    # L 비교 (필수)
    if not compare_hex_values(client_round.get("L", ""), server_round.get("L", "")):
        return ComparisonResult(
            match=False,
            divergence_round=round_idx,
            divergence_type=DivergenceType.L_MISMATCH,
            client_value=normalize_hex(client_round.get("L", "")),
            server_value=normalize_hex(server_round.get("L", "")),
            details={"field": "L", "round": round_idx}
        )

    # R 비교 (필수)
    if not compare_hex_values(client_round.get("R", ""), server_round.get("R", "")):
        return ComparisonResult(
            match=False,
            divergence_round=round_idx,
            divergence_type=DivergenceType.R_MISMATCH,
            client_value=normalize_hex(client_round.get("R", "")),
            server_value=normalize_hex(server_round.get("R", "")),
            details={"field": "R", "round": round_idx}
        )

    # w 비교 (클라이언트가 제공한 경우에만 - w는 L/R에서 deterministic하게 계산됨)
    client_w = client_round.get("w", "")
    if client_w and not compare_hex_values(client_w, server_round.get("w", "")):
        return ComparisonResult(
            match=False,
            divergence_round=round_idx,
            divergence_type=DivergenceType.W_MISMATCH,
            client_value=normalize_hex(client_w),
            server_value=normalize_hex(server_round.get("w", "")),
            details={"field": "w", "round": round_idx}
        )

    # w_inv 비교 (클라이언트가 제공한 경우에만)
    client_w_inv = client_round.get("w_inv", "")
    if client_w_inv and not compare_hex_values(client_w_inv, server_round.get("w_inv", "")):
        return ComparisonResult(
            match=False,
            divergence_round=round_idx,
            divergence_type=DivergenceType.W_INV_MISMATCH,
            client_value=normalize_hex(client_w_inv),
            server_value=normalize_hex(server_round.get("w_inv", "")),
            details={"field": "w_inv", "round": round_idx}
        )

    # P_old 비교 (클라이언트가 제공한 경우에만)
    client_p_old = client_round.get("P_old", "")
    if client_p_old and not compare_hex_values(client_p_old, server_round.get("P_old", "")):
        return ComparisonResult(
            match=False,
            divergence_round=round_idx,
            divergence_type=DivergenceType.P_OLD_MISMATCH,
            client_value=normalize_hex(client_round.get("P_old", "")),
            server_value=normalize_hex(server_round.get("P_old", "")),
            details={"field": "P_old", "round": round_idx}
        )

    # P_new 비교 (클라이언트가 제공한 경우에만)
    client_p_new = client_round.get("P_new", "")
    if client_p_new and not compare_hex_values(client_p_new, server_round.get("P_new", "")):
        return ComparisonResult(
            match=False,
            divergence_round=round_idx,
            divergence_type=DivergenceType.P_NEW_MISMATCH,
            client_value=normalize_hex(client_p_new),
            server_value=normalize_hex(server_round.get("P_new", "")),
            details={"field": "P_new", "round": round_idx}
        )

    return ComparisonResult(
        match=True,
        divergence_round=None,
        divergence_type=DivergenceType.NONE,
        client_value=None,
        server_value=None,
        details={"round": round_idx, "status": "match"}
    )


def compare_traces(client_trace: Dict[str, Any], server_trace: Dict[str, Any]) -> Tuple[bool, List[ComparisonResult]]:
    """
    Compare client and server IPP traces

    Expected format:
    {
        "rounds": [
            {"round": 0, "L": "...", "R": "...", "w": "...", "w_inv": "...", "P_old": "...", "P_new": "..."},
            ...
        ],
        "final": {
            "P_expected": "...",
            "P_transcript": "...",
            "final_a": "...",
            "final_b": "..."
        }
    }
    """
    results = []
    all_match = True

    client_rounds = client_trace.get("rounds", client_trace.get("p_trace", []))
    server_rounds = server_trace.get("rounds", server_trace.get("p_trace", []))

    # 라운드 수 비교
    if len(client_rounds) != len(server_rounds):
        results.append(ComparisonResult(
            match=False,
            divergence_round=0,
            divergence_type=DivergenceType.ROUND_COUNT_MISMATCH,
            client_value=str(len(client_rounds)),
            server_value=str(len(server_rounds)),
            details={"client_rounds": len(client_rounds), "server_rounds": len(server_rounds)}
        ))
        return False, results

    # 각 라운드 비교
    for i in range(len(client_rounds)):
        result = compare_round(client_rounds[i], server_rounds[i], i)
        results.append(result)
        if not result.match:
            all_match = False

    # 최종 값 비교
    client_final = client_trace.get("final", {})
    server_final = server_trace.get("final", {})

    if client_final and server_final:
        # P_expected 비교
        if not compare_hex_values(client_final.get("P_expected", ""), server_final.get("P_expected", "")):
            results.append(ComparisonResult(
                match=False,
                divergence_round=len(client_rounds),
                divergence_type=DivergenceType.FINAL_P_MISMATCH,
                client_value=normalize_hex(client_final.get("P_expected", "")),
                server_value=normalize_hex(server_final.get("P_expected", "")),
                details={"field": "P_expected", "stage": "final"}
            ))
            all_match = False

        # final_a 비교
        if not compare_hex_values(client_final.get("final_a", ""), server_final.get("final_a", "")):
            results.append(ComparisonResult(
                match=False,
                divergence_round=len(client_rounds),
                divergence_type=DivergenceType.FINAL_A_MISMATCH,
                client_value=normalize_hex(client_final.get("final_a", "")),
                server_value=normalize_hex(server_final.get("final_a", "")),
                details={"field": "final_a", "stage": "final"}
            ))
            all_match = False

        # final_b 비교
        if not compare_hex_values(client_final.get("final_b", ""), server_final.get("final_b", "")):
            results.append(ComparisonResult(
                match=False,
                divergence_round=len(client_rounds),
                divergence_type=DivergenceType.FINAL_B_MISMATCH,
                client_value=normalize_hex(client_final.get("final_b", "")),
                server_value=normalize_hex(server_final.get("final_b", "")),
                details={"field": "final_b", "stage": "final"}
            ))
            all_match = False

    return all_match, results


def generate_report(
    client_trace: Dict[str, Any],
    server_trace: Dict[str, Any],
    comparison_results: List[ComparisonResult],
    all_match: bool,
    output_path: str
) -> str:
    """Generate markdown comparison report"""

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    report = f"""# IPP Trace Comparison Report

Generated: {timestamp}

## Summary

| Item | Value |
|------|-------|
| All Rounds Match | {'✅ YES' if all_match else '❌ NO'} |
| Client Rounds | {len(client_trace.get('rounds', client_trace.get('p_trace', [])))} |
| Server Rounds | {len(server_trace.get('rounds', server_trace.get('p_trace', [])))} |

"""

    # 분기점 찾기
    divergence = None
    for result in comparison_results:
        if not result.match:
            divergence = result
            break

    if divergence:
        report += f"""## Divergence Detected

| Field | Value |
|-------|-------|
| Round | {divergence.divergence_round} |
| Type | `{divergence.divergence_type}` |
| Client Value | `{divergence.client_value[:32]}...` |
| Server Value | `{divergence.server_value[:32]}...` |

### Root Cause Analysis

"""
        if divergence.divergence_type == DivergenceType.L_MISMATCH:
            report += "- L commitment mismatch - 클라이언트와 서버의 L_k 값이 다릅니다.\n"
            report += "- **fix_hint**: L 벡터 생성 로직 확인 필요\n"
        elif divergence.divergence_type == DivergenceType.R_MISMATCH:
            report += "- R commitment mismatch - 클라이언트와 서버의 R_k 값이 다릅니다.\n"
            report += "- **fix_hint**: R 벡터 생성 로직 확인 필요\n"
        elif divergence.divergence_type == DivergenceType.W_MISMATCH:
            report += "- w challenge mismatch - Fiat-Shamir 챌린지 계산이 다릅니다.\n"
            report += "- **fix_hint**: FS 해시 입력 순서 (L||R) 및 도메인 태그 확인\n"
        elif divergence.divergence_type == DivergenceType.P_OLD_MISMATCH:
            report += "- P_old mismatch - 이전 라운드에서 이미 분기가 발생했습니다.\n"
            report += "- **fix_hint**: 이전 라운드의 P 변환 로직 확인\n"
        elif divergence.divergence_type == DivergenceType.P_NEW_MISMATCH:
            report += "- P_new mismatch - P 변환 로직이 다릅니다.\n"
            report += "- **fix_hint**: P' = w^(-1)*L + P + w*R 수식 확인\n"
    else:
        report += """## All Rounds Match ✅

모든 라운드에서 클라이언트와 서버의 값이 일치합니다.

"""

    # 라운드별 상세
    report += """## Round-by-Round Comparison

| Round | L | R | w | P_old | P_new | Status |
|-------|---|---|---|-------|-------|--------|
"""

    client_rounds = client_trace.get('rounds', client_trace.get('p_trace', []))
    server_rounds = server_trace.get('rounds', server_trace.get('p_trace', []))

    for i, result in enumerate(comparison_results):
        if result.divergence_type == DivergenceType.ROUND_COUNT_MISMATCH:
            continue
        if i >= len(client_rounds) or i >= len(server_rounds):
            continue

        cr = client_rounds[i]
        sr = server_rounds[i]

        l_match = "✅" if compare_hex_values(cr.get("L", ""), sr.get("L", "")) else "❌"
        r_match = "✅" if compare_hex_values(cr.get("R", ""), sr.get("R", "")) else "❌"
        w_match = "✅" if compare_hex_values(cr.get("w", ""), sr.get("w", "")) else "❌"
        p_old_match = "✅" if compare_hex_values(cr.get("P_old", ""), sr.get("P_old", "")) else "❌"
        p_new_match = "✅" if compare_hex_values(cr.get("P_new", ""), sr.get("P_new", "")) else "❌"

        status = "✅ MATCH" if result.match else f"❌ {result.divergence_type}"
        report += f"| {i} | {l_match} | {r_match} | {w_match} | {p_old_match} | {p_new_match} | {status} |\n"

    # 최종 값 비교
    report += """
## Final Values Comparison

"""
    client_final = client_trace.get("final", {})
    server_final = server_trace.get("final", {})

    if client_final or server_final:
        report += "| Field | Client | Server | Match |\n"
        report += "|-------|--------|--------|-------|\n"

        for field in ["P_expected", "P_transcript", "final_a", "final_b"]:
            cv = normalize_hex(client_final.get(field, ""))
            sv = normalize_hex(server_final.get(field, ""))
            match = "✅" if cv == sv else "❌"
            cv_display = cv[:32] + "..." if len(cv) > 32 else cv
            sv_display = sv[:32] + "..." if len(sv) > 32 else sv
            report += f"| {field} | `{cv_display}` | `{sv_display}` | {match} |\n"

    # 검증 결과
    report += f"""
## Verification Result

```json
{{
    "verified": {str(all_match).lower()},
    "left_equals_right": {str(all_match).lower()},
    "divergence_round": {divergence.divergence_round if divergence else "null"},
    "divergence_type": "{divergence.divergence_type if divergence else 'none'}",
    "root_cause": "{divergence.divergence_type if divergence else 'none'}",
    "fix_hint": "{'check_' + divergence.divergence_type if divergence else 'none'}"
}}
```
"""

    # 파일 저장
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(report)

    return report


def compare_from_files(client_trace_path: str, server_trace_path: str, output_path: str) -> Dict[str, Any]:
    """Load traces from files and compare"""

    with open(client_trace_path, 'r', encoding='utf-8') as f:
        client_trace = json.load(f)

    with open(server_trace_path, 'r', encoding='utf-8') as f:
        server_trace = json.load(f)

    all_match, results = compare_traces(client_trace, server_trace)
    report = generate_report(client_trace, server_trace, results, all_match, output_path)

    # 분기점 찾기
    divergence = None
    for result in results:
        if not result.match:
            divergence = result
            break

    return {
        "verified": all_match,
        "left_equals_right": all_match,
        "divergence_round": divergence.divergence_round if divergence else None,
        "divergence_type": divergence.divergence_type if divergence else DivergenceType.NONE,
        "client_P": divergence.client_value if divergence else None,
        "server_P": divergence.server_value if divergence else None,
        "report_path": output_path
    }


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 3:
        print("Usage: python ipp_trace_comparator.py <client_trace.json> <server_trace.json> [output_report.md]")
        sys.exit(1)

    client_path = sys.argv[1]
    server_path = sys.argv[2]
    output_path = sys.argv[3] if len(sys.argv) > 3 else "logs/ipp_compare_report.md"

    result = compare_from_files(client_path, server_path, output_path)
    print(json.dumps(result, indent=2, default=str))

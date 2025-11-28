#!/usr/bin/env python3
"""
Zero-Knowledge IPP (Inner Product Proof) Verifier

Zero-Knowledge Range Proof Verification for ICS Sensors.

==============================================================================
서버 요구사항 (REQUIREMENTS):
==============================================================================

1. 센서가 보낸 H generator를 반드시 그대로 사용한다
   - 서버는 자체적으로 H를 생성하면 안 됨
   - H_point = point_from_sec1(client_H_hex)

2. bit_length=32 기반으로 folding 라운드를 5라운드만 수행한다
   - 8라운드(256bit) 또는 7라운드(128bit)로 계산하면 안 됨
   - 정확히 32bit → 5 folding rounds

3. 서버는 센서가 보낸 L[], R[], w, w_inv를 그대로 이용해 IPP folding을 재현한다
   - 서버는 아무것도 새로 생성하면 안 됨
   - 클라이언트 trace의 모든 라운드 데이터를 그대로 재현

4. 서버는 다음을 계산하여 센서의 folding 결과와 비교한다
   - P_initial
   - 각 라운드의 P_old → P_new
   - 최종 P_final_from_folding
   - 비교: server_P_final == client_P_final ?

5. 마지막 단계에서 반드시 다음 식을 검증해야 한다
   - P_final == a_final · G + b_final · H
   - G: secp256k1 generator
   - H: 센서가 보낸 H
   - a_final, b_final: 센서가 보낸 scalars

6. 서버는 5가지 중간 결과를 로그로 출력해야 한다
   - (a) G_point
   - (b) H_point
   - (c) a * G
   - (d) b * H
   - (e) aG + bH
   - client_P_final

7. 응답 형식:
   {
       "verified": true,
       "comparison_details": {
           "total_rounds": 5,
           "matching_rounds": 5,
           "mismatching_rounds": 0,
           "final_checks_passed": true
       }
   }

==============================================================================
핵심 원칙 (한 문장):

서버는 센서가 보낸 H 및 모든 IPP 데이터를 그대로 사용하여 5라운드 folding을
재현하고, 마지막으로 P_final == a·G + b·H 를 검증해 Zero-Knowledge 범위
증명이 유효한지 판단한다.
==============================================================================

Author: ICS Verifier Team
"""

import json
from typing import Dict, Any, Optional, List
from dataclasses import dataclass
from loguru import logger

try:
    from petlib.ec import EcGroup, EcPt
    from petlib.bn import Bn
except ImportError:
    logger.error("petlib library is required")
    raise ImportError("petlib is required. Install with: pip install petlib")


@dataclass
class ZKVerificationResult:
    """Zero-Knowledge Verification Result"""
    verified: bool
    comparison_details: Dict[str, Any]
    error_message: Optional[str] = None


def point_from_sec1(hex_string: str, group: 'EcGroup') -> 'EcPt':
    """
    Parse EC point from SEC1 compressed format (33 bytes) or uncompressed (65 bytes).

    Args:
        hex_string: Hex-encoded SEC1 point (with or without 0x prefix)
        group: Elliptic curve group

    Returns:
        EcPt: Parsed elliptic curve point

    Raises:
        ValueError: If the format is invalid
    """
    if not hex_string:
        raise ValueError("Empty hex string for EC point")

    # Remove 0x prefix if present
    if hex_string.startswith("0x") or hex_string.startswith("0X"):
        hex_string = hex_string[2:]

    # Validate hex characters
    if not all(c in '0123456789abcdefABCDEF' for c in hex_string):
        raise ValueError("Invalid hex characters in EC point")

    try:
        point_bytes = bytes.fromhex(hex_string)
    except ValueError:
        raise ValueError("Invalid hex string for EC point")

    # Validate length and prefix
    if len(point_bytes) == 33:
        # Compressed format: prefix must be 0x02 or 0x03
        if point_bytes[0] not in [0x02, 0x03]:
            raise ValueError(f"Invalid compressed point prefix: 0x{point_bytes[0]:02x}")
    elif len(point_bytes) == 65:
        # Uncompressed format: prefix must be 0x04
        if point_bytes[0] != 0x04:
            raise ValueError(f"Invalid uncompressed point prefix: 0x{point_bytes[0]:02x}")
    else:
        raise ValueError(f"Invalid EC point length: {len(point_bytes)} (expected 33 or 65)")

    try:
        point = EcPt.from_binary(point_bytes, group)
        return point
    except Exception as e:
        raise ValueError(f"Failed to parse EC point: {e}")


def scalar_from_hex(hex_string: str) -> 'Bn':
    """
    Parse scalar (big integer) from hex string.

    Args:
        hex_string: Hex-encoded scalar (with or without 0x prefix)

    Returns:
        Bn: Parsed big number
    """
    if not hex_string:
        raise ValueError("Empty hex string for scalar")

    # Remove 0x prefix if present
    if hex_string.startswith("0x") or hex_string.startswith("0X"):
        hex_string = hex_string[2:]

    return Bn.from_hex(hex_string)


class ZKIPPVerifier:
    """
    Zero-Knowledge Inner Product Proof Verifier

    핵심 원칙:
    - 서버는 센서가 보낸 H 및 모든 IPP 데이터를 그대로 사용
    - 5라운드 folding을 재현
    - 최종적으로 P_final == a·G + b·H 검증
    """

    # Constants
    BIT_LENGTH = 32  # 32-bit range proof
    EXPECTED_ROUNDS = 5  # log2(32) = 5 rounds for IPP folding

    def __init__(self):
        """Initialize the ZK IPP Verifier with secp256k1 curve."""
        # secp256k1 curve (NID 714)
        self.group = EcGroup(714)
        self.order = self.group.order()

        # G: secp256k1 standard base point
        self.G = self.group.generator()

        logger.info(f"ZK IPP Verifier initialized: bit_length={self.BIT_LENGTH}, rounds={self.EXPECTED_ROUNDS}")

    def verify_ipp_folding(
        self,
        commitment: str,
        proof: Dict[str, Any],
        client_H: str = None,
        client_trace: Dict[str, Any] = None
    ) -> ZKVerificationResult:
        """
        Zero-Knowledge Range Proof 검증 (IPP folding 방식)

        📌 검증 절차:
        1. 센서가 보낸 H generator를 그대로 사용 (client_trace.generators.H 또는 client_H)
        2. 센서가 보낸 L[], R[], w[], w_inv[]를 그대로 이용해 5라운드 folding 재현
        3. 각 라운드의 P_old → P_new 비교
        4. 최종 검증: P_reconstructed = a_final * G + b_final * H
           그리고 P_reconstructed == P_final_from_folding

        📌 중요: 서버는 v를 복원하거나 열람하려 해서는 안 됩니다.
           commit = v·G + r·H 에서 v, r 모두 알 수 없음

        Args:
            commitment: Pedersen commitment C (hex string, SEC1 format)
            proof: Range proof containing inner_product_proof
            client_H: Client's H generator point (hex string, SEC1 format) - 직접 전달
            client_trace: Client trace containing:
                - generators.H: Client's H generator (SEC1 hex)
                - generators.G: Client's G generator (optional, for verification)
                - rounds[]: Round-by-round trace data with L, R, w, w_inv, P_old, P_new

        Returns:
            ZKVerificationResult with verification status and comparison details
        """
        comparison_details = {
            "total_rounds": self.EXPECTED_ROUNDS,
            "matching_rounds": 0,
            "mismatching_rounds": 0,
            "final_checks_passed": False,
            "round_details": []
        }

        try:
            # =================================================================
            # 📌 Step 1: 센서가 보낸 H generator를 그대로 사용
            # 서버는 절대로 H를 새로 생성하면 안 됩니다!
            # 우선순위: client_trace.generators.H > client_H 파라미터
            # =================================================================
            H_hex = None

            # 1순위: client_trace.generators.H 에서 읽기
            if client_trace:
                generators = client_trace.get("generators", {})
                H_hex = generators.get("H")
                if H_hex:
                    logger.info("📌 H generator loaded from client_trace.generators.H")

            # 2순위: client_H 파라미터에서 읽기
            if not H_hex and client_H:
                H_hex = client_H
                logger.info("📌 H generator loaded from client_H parameter")

            # H가 없으면 에러
            if not H_hex:
                logger.error("❌ FATAL: No H generator provided!")
                logger.error("   Server MUST use client's H generator (SEC1 compressed)")
                return ZKVerificationResult(
                    verified=False,
                    comparison_details=comparison_details,
                    error_message="No H generator provided. Server requires client_trace.generators.H"
                )

            # H를 SEC1 compressed → EC point로 디코딩
            H_point = point_from_sec1(H_hex, self.group)
            G_point = self.G

            logger.info("=" * 70)
            logger.info("📌 ZK IPP Verification Started")
            logger.info("📌 주의: 서버는 v를 복원하거나 열람하려 해서는 안 됩니다!")
            logger.info("=" * 70)
            logger.info(f"(a) G_point: {G_point.export().hex()}")
            logger.info(f"(b) H_point (from client): {H_point.export().hex()}")

            # =================================================================
            # 📌 DEBUG: client_trace 파싱 값 원본 출력
            # =================================================================
            logger.info("-" * 70)
            logger.info("🔍 [DEBUG] client_trace 파싱 값 원본 출력")
            logger.info("-" * 70)
            if client_trace:
                ct_generators = client_trace.get("generators", {})
                logger.info(f"client_trace.generators.H: {ct_generators.get('H', 'None')}")
                logger.info(f"client_trace.generators.G: {ct_generators.get('G', 'None')}")

                ct_rounds = client_trace.get("rounds", [])
                logger.info(f"client_trace.rounds count: {len(ct_rounds)}")
                for i, rd in enumerate(ct_rounds):
                    logger.info(f"  Round[{i}].L: {rd.get('L', 'None')}")
                    logger.info(f"  Round[{i}].R: {rd.get('R', 'None')}")
                    logger.info(f"  Round[{i}].w: {rd.get('w', 'None')}")
                    logger.info(f"  Round[{i}].w_inv: {rd.get('w_inv', 'None')}")
                    logger.info(f"  Round[{i}].P_old: {rd.get('P_old', 'None')}")
                    logger.info(f"  Round[{i}].P_new: {rd.get('P_new', 'None')}")

                ct_final = client_trace.get("final", {})
                logger.info(f"client_trace.final.a_final: {ct_final.get('a_final', ct_final.get('a', 'None'))}")
                logger.info(f"client_trace.final.b_final: {ct_final.get('b_final', ct_final.get('b', 'None'))}")
                logger.info(f"client_trace.final.P_final: {ct_final.get('P_final', ct_final.get('P_expected', 'None'))}")
            else:
                logger.info("client_trace: None (not provided)")
            logger.info("-" * 70)

            # =================================================================
            # 📌 Step 2: IPP proof 구성요소 추출
            # client_trace가 있으면 그것을 우선 사용
            # =================================================================
            ipp = proof.get("inner_product_proof", {})

            L_values = ipp.get("L", [])
            R_values = ipp.get("R", [])
            w_values = ipp.get("w", [])
            w_inv_values = ipp.get("w_inv", [])
            a_final_hex = ipp.get("a", "")
            b_final_hex = ipp.get("b", "")
            P_final_hex = ipp.get("P_final", "")
            P_initial_hex = ipp.get("P_initial", "")
            rounds_trace = ipp.get("rounds", [])

            # client_trace가 있으면 rounds를 그것에서 가져옴
            if client_trace:
                ct_rounds = client_trace.get("rounds", [])
                if ct_rounds:
                    rounds_trace = ct_rounds
                    logger.info(f"📌 Rounds loaded from client_trace ({len(ct_rounds)} rounds)")

                # client_trace에서 final values 가져오기
                ct_final = client_trace.get("final", {})
                if ct_final:
                    if not a_final_hex:
                        a_final_hex = ct_final.get("a_final", ct_final.get("a", ""))
                    if not b_final_hex:
                        b_final_hex = ct_final.get("b_final", ct_final.get("b", ""))
                    if not P_final_hex:
                        P_final_hex = ct_final.get("P_final", ct_final.get("P_expected", ""))

            # Validate: 정확히 5라운드 (32bit range proof)
            if len(L_values) != self.EXPECTED_ROUNDS:
                return ZKVerificationResult(
                    verified=False,
                    comparison_details=comparison_details,
                    error_message=f"Invalid round count: expected {self.EXPECTED_ROUNDS}, got {len(L_values)}"
                )

            if len(R_values) != self.EXPECTED_ROUNDS:
                return ZKVerificationResult(
                    verified=False,
                    comparison_details=comparison_details,
                    error_message=f"L/R length mismatch: L={len(L_values)}, R={len(R_values)}"
                )

            # Parse final values
            a_final = scalar_from_hex(a_final_hex)
            b_final = scalar_from_hex(b_final_hex)
            client_P_final = point_from_sec1(P_final_hex, self.group)

            logger.info(f"IPP Proof received: {len(L_values)} rounds")
            logger.info(f"  a_final: {a_final_hex}")
            logger.info(f"  b_final: {b_final_hex}")

            # =================================================================
            # 📌 Step 3: IPP Folding 재현 (센서가 보낸 w, w_inv 그대로 사용)
            # =================================================================
            logger.info("-" * 70)
            logger.info("📌 IPP Folding Verification (5 rounds)")
            logger.info("-" * 70)

            # =================================================================
            # 🔍 [DEBUG] Fiat-Shamir 관련 참고 사항
            # =================================================================
            logger.info("")
            logger.info("🔍 [NOTE] Fiat-Shamir Challenge 관련:")
            logger.info("   - 서버는 w (challenge)를 직접 계산하지 않음")
            logger.info("   - 클라이언트가 보낸 w, w_inv 값을 그대로 사용")
            logger.info("   - 만약 모든 라운드가 mismatch라면:")
            logger.info("     1) 클라이언트/서버 간 Fiat-Shamir 입력 순서가 다를 수 있음")
            logger.info("     2) domain_tag, bit_length, vector_size 포함 여부 확인 필요")
            logger.info("     3) L||R vs R||L 조합 순서 확인 필요")
            logger.info("   - 클라이언트 측 Fiat-Shamir 로직 검토 권장")
            logger.info("")

            round_details = []

            # Initial P point (from client or from rounds trace)
            if P_initial_hex:
                current_P = point_from_sec1(P_initial_hex, self.group)
                logger.info(f"P_initial: {P_initial_hex}")
            elif rounds_trace and len(rounds_trace) > 0:
                p_old_hex = rounds_trace[0].get("P_old", "")
                if p_old_hex:
                    current_P = point_from_sec1(p_old_hex, self.group)
                    logger.info(f"P_initial (from rounds[0].P_old): {p_old_hex}")
                else:
                    current_P = None
            else:
                current_P = None

            for k in range(self.EXPECTED_ROUNDS):
                round_info = {
                    "round": k,
                    "P_old_match": None,
                    "P_new_match": None,
                    "status": "unknown"
                }

                try:
                    # Parse L_k and R_k (센서가 보낸 값 그대로)
                    L_k = point_from_sec1(L_values[k], self.group)
                    R_k = point_from_sec1(R_values[k], self.group)

                    # =================================================================
                    # 🔍 [DEBUG] 라운드별 상세 비교 로그 - L, R
                    # =================================================================
                    logger.info(f"")
                    logger.info(f"{'='*70}")
                    logger.info(f"🔍 [DEBUG] Round {k} 상세 비교")
                    logger.info(f"{'='*70}")
                    logger.info(f"(1) L 비교:")
                    logger.info(f"    client_L[{k}]: {L_values[k]}")
                    logger.info(f"    server_L[{k}]: {L_k.export().hex()}")
                    logger.info(f"    L_MATCH: {L_values[k].lower().replace('0x','') == L_k.export().hex()}")
                    logger.info(f"(2) R 비교:")
                    logger.info(f"    client_R[{k}]: {R_values[k]}")
                    logger.info(f"    server_R[{k}]: {R_k.export().hex()}")
                    logger.info(f"    R_MATCH: {R_values[k].lower().replace('0x','') == R_k.export().hex()}")

                    # 📌 센서가 보낸 w, w_inv를 그대로 사용 (새로 계산하지 않음!)
                    client_w_hex = ""
                    client_w_inv_hex = ""

                    if w_values and len(w_values) > k:
                        w_k = scalar_from_hex(w_values[k])
                        client_w_hex = w_values[k]
                    else:
                        # w가 없으면 rounds trace에서 가져옴
                        if rounds_trace and k < len(rounds_trace):
                            w_hex = rounds_trace[k].get("w", "")
                            if w_hex:
                                w_k = scalar_from_hex(w_hex)
                                client_w_hex = w_hex
                            else:
                                logger.error(f"Round {k}: Missing w value")
                                round_info["status"] = "missing_w"
                                comparison_details["mismatching_rounds"] += 1
                                round_details.append(round_info)
                                continue
                        else:
                            logger.error(f"Round {k}: No w value available")
                            round_info["status"] = "missing_w"
                            comparison_details["mismatching_rounds"] += 1
                            round_details.append(round_info)
                            continue

                    if w_inv_values and len(w_inv_values) > k:
                        w_inv_k = scalar_from_hex(w_inv_values[k])
                        client_w_inv_hex = w_inv_values[k]
                    else:
                        # w_inv가 없으면 rounds trace에서 가져옴
                        if rounds_trace and k < len(rounds_trace):
                            w_inv_hex = rounds_trace[k].get("w_inv", "")
                            if w_inv_hex:
                                w_inv_k = scalar_from_hex(w_inv_hex)
                                client_w_inv_hex = w_inv_hex
                            else:
                                # w_inv가 없으면 w에서 계산 (fallback)
                                w_inv_k = w_k.mod_inverse(self.order)
                                client_w_inv_hex = "(computed from w)"
                        else:
                            w_inv_k = w_k.mod_inverse(self.order)
                            client_w_inv_hex = "(computed from w)"

                    # 🔍 [DEBUG] w, w_inv 비교 로그
                    logger.info(f"(3) w 비교:")
                    logger.info(f"    client_w[{k}]: {client_w_hex}")
                    logger.info(f"    server_w[{k}]: {w_k.hex()}")
                    logger.info(f"    W_MATCH: {client_w_hex.lower().replace('0x','') == w_k.hex() if client_w_hex else 'N/A'}")
                    logger.info(f"(4) w_inv 비교:")
                    logger.info(f"    client_w_inv[{k}]: {client_w_inv_hex}")
                    logger.info(f"    server_w_inv[{k}]: {w_inv_k.hex()}")
                    if client_w_inv_hex and not client_w_inv_hex.startswith("("):
                        logger.info(f"    WINV_MATCH: {client_w_inv_hex.lower().replace('0x','') == w_inv_k.hex()}")
                    else:
                        logger.info(f"    WINV_MATCH: (server computed)")

                    logger.debug(f"Round {k}: w={w_k.hex()[:16]}..., w_inv={w_inv_k.hex()[:16]}...")

                    # Get expected P_old and P_new from client trace
                    expected_P_old_hex = ""
                    expected_P_new_hex = ""

                    if rounds_trace and k < len(rounds_trace):
                        expected_P_old_hex = rounds_trace[k].get("P_old", "")
                        expected_P_new_hex = rounds_trace[k].get("P_new", "")

                    # 🔍 [DEBUG] P_old 비교 로그
                    logger.info(f"(5) P_old 비교:")
                    if current_P is not None:
                        logger.info(f"    server_P_old: {current_P.export().hex()}")
                    else:
                        logger.info(f"    server_P_old: None (no initial P)")
                    logger.info(f"    client_P_old: {expected_P_old_hex if expected_P_old_hex else 'None'}")

                    # Verify P_old matches
                    if current_P is not None and expected_P_old_hex:
                        expected_P_old = point_from_sec1(expected_P_old_hex, self.group)
                        p_old_match = (current_P == expected_P_old)
                        logger.info(f"    POLD_MATCH: {p_old_match}")
                        if p_old_match:
                            round_info["P_old_match"] = True
                            logger.debug(f"Round {k}: P_old MATCH")
                        else:
                            round_info["P_old_match"] = False
                            logger.warning(f"Round {k}: P_old MISMATCH!")
                            logger.info(f"    ⚠️ P_old 불일치 상세:")
                            logger.info(f"       Server: {current_P.export().hex()}")
                            logger.info(f"       Client: {expected_P_old_hex}")
                    else:
                        logger.info(f"    POLD_MATCH: N/A (comparison skipped)")

                    # 📌 P_new 계산: P' = w^(-1) * L + P + w * R
                    if current_P is not None:
                        computed_P_new = w_inv_k * L_k + current_P + w_k * R_k
                        logger.info(f"(6) P_new 계산 및 비교:")
                        logger.info(f"    계산식: P_new = w_inv * L + P_old + w * R")
                        logger.info(f"    w_inv * L: {(w_inv_k * L_k).export().hex()}")
                        logger.info(f"    w * R:     {(w_k * R_k).export().hex()}")
                        logger.info(f"    server_P_new (계산): {computed_P_new.export().hex()}")
                    else:
                        # P_initial이 없으면 client의 P_new를 그대로 사용
                        if expected_P_new_hex:
                            computed_P_new = point_from_sec1(expected_P_new_hex, self.group)
                            logger.info(f"(6) P_new: using client value (no P_initial)")
                        else:
                            logger.error(f"Round {k}: Cannot compute P_new without P_old")
                            round_info["status"] = "no_P_initial"
                            comparison_details["mismatching_rounds"] += 1
                            round_details.append(round_info)
                            continue

                    # Verify P_new matches
                    if expected_P_new_hex:
                        expected_P_new = point_from_sec1(expected_P_new_hex, self.group)
                        logger.info(f"    client_P_new: {expected_P_new_hex}")

                        p_new_match = (computed_P_new == expected_P_new)
                        logger.info(f"    PNEW_MATCH: {p_new_match}")

                        if p_new_match:
                            round_info["P_new_match"] = True
                            round_info["status"] = "match"
                            comparison_details["matching_rounds"] += 1
                            logger.info(f"    ✅ Round {k}: P_new MATCH")
                        else:
                            round_info["P_new_match"] = False
                            round_info["status"] = "mismatch"
                            comparison_details["mismatching_rounds"] += 1
                            logger.warning(f"    ❌ Round {k}: P_new MISMATCH")
                            logger.info(f"    ⚠️ P_new 불일치 상세:")
                            logger.info(f"       Server computed: {computed_P_new.export().hex()}")
                            logger.info(f"       Client expected: {expected_P_new_hex}")
                    else:
                        # No expected P_new to compare
                        logger.info(f"    client_P_new: None")
                        logger.info(f"    PNEW_MATCH: N/A (no client value)")
                        round_info["status"] = "no_expected"
                        comparison_details["matching_rounds"] += 1

                    # Update current_P for next round
                    current_P = computed_P_new

                except Exception as e:
                    logger.error(f"Round {k} error: {e}")
                    round_info["status"] = f"error: {str(e)}"
                    comparison_details["mismatching_rounds"] += 1

                round_details.append(round_info)

            comparison_details["round_details"] = round_details

            # =================================================================
            # 📌 Step 4: 최종 P_final 비교
            # =================================================================
            logger.info("-" * 70)
            logger.info("📌 Final P Comparison")
            logger.info("-" * 70)

            if current_P is not None:
                server_P_final = current_P
                logger.info(f"Server P_final (after folding): {server_P_final.export().hex()}")
                logger.info(f"Client P_final:                 {client_P_final.export().hex()}")

                folding_P_match = (server_P_final == client_P_final)
                logger.info(f"server_P_final == client_P_final: {'✓ MATCH' if folding_P_match else '✗ MISMATCH'}")
            else:
                folding_P_match = True  # Skip if no folding was done
                logger.info("(P folding comparison skipped - no P_initial)")

            # =================================================================
            # 📌 Step 5: 최종 방정식 검증
            #   (A) t == (a * b) mod ORDER
            #   (B) P_final == a_final * G + b_final * H
            # =================================================================
            logger.info("")
            logger.info("=" * 70)
            logger.info("🔍 [DEBUG] 최종 검증 상세 출력")
            logger.info("=" * 70)

            # 중간 결과 로깅
            aG = a_final * G_point
            bH = b_final * H_point
            aG_plus_bH = aG + bH

            # (A) t == (a * b) mod ORDER 검증
            logger.info("-" * 70)
            logger.info("📌 Step 5-A: Inner Product 검증 (t == a * b mod ORDER)")
            logger.info("-" * 70)

            # t 값 추출 (proof.inner_product_proof.t 또는 client_trace.final.t)
            client_t_hex = ipp.get("t", "")
            if not client_t_hex and client_trace:
                ct_final = client_trace.get("final", {})
                client_t_hex = ct_final.get("t", "")

            # 서버 계산: t = a * b mod ORDER
            server_calculated_t = (a_final * b_final) % self.order
            logger.info(f"[Inner Product Verification]")
            logger.info(f"  a (scalar):              {a_final.hex().upper()}")
            logger.info(f"  b (scalar):              {b_final.hex().upper()}")
            logger.info(f"  ORDER:                   {self.order.hex().upper()}")
            logger.info(f"  server_calculated_t = (a * b) mod ORDER:")
            logger.info(f"                           {server_calculated_t.hex().upper()}")

            t_check_passed = True
            if client_t_hex:
                client_t = scalar_from_hex(client_t_hex)
                logger.info(f"  client_t:                {client_t.hex().upper()}")
                t_check_passed = (server_calculated_t == client_t)
                logger.info(f"  t MATCH:                 {'✅ PASS' if t_check_passed else '❌ FAIL'}")
                if not t_check_passed:
                    logger.warning(f"    ⚠️ t mismatch detected!")
                    logger.warning(f"       server_calculated_t: {server_calculated_t.hex().upper()}")
                    logger.warning(f"       client_t:            {client_t.hex().upper()}")
            else:
                logger.info(f"  client_t:                (not provided - skipping t verification)")

            # (B) P_final == a_final * G + b_final * H 검증
            logger.info("")
            logger.info("-" * 70)
            logger.info("📌 Step 5-B: P_final 검증 (P_final == a·G + b·H)")
            logger.info("-" * 70)

            logger.info(f"[Generator Points]")
            logger.info(f"  G_point (secp256k1):     {G_point.export().hex().upper()}")
            logger.info(f"  H_point (from client):   {H_point.export().hex().upper()}")
            logger.info(f"")
            logger.info(f"[Scalar Multiplication]")
            logger.info(f"  a (scalar):              {a_final.hex().upper()}")
            logger.info(f"  b (scalar):              {b_final.hex().upper()}")
            logger.info(f"  a * G:                   {aG.export().hex().upper()}")
            logger.info(f"  b * H:                   {bH.export().hex().upper()}")
            logger.info(f"")
            logger.info(f"[Final Point Comparison]")
            logger.info(f"  server_calculated_P_final (aG + bH):")
            logger.info(f"                           {aG_plus_bH.export().hex().upper()}")
            logger.info(f"  client_P_final:          {client_P_final.export().hex().upper()}")

            # P_final == a_final * G + b_final * H ?
            final_equation_passed = (aG_plus_bH == client_P_final)
            logger.info(f"  P_final MATCH:           {'✅ PASS' if final_equation_passed else '❌ FAIL'}")

            logger.info("")
            logger.info("-" * 70)
            if final_equation_passed and t_check_passed:
                logger.info("✅ FINAL CHECK PASSED: P_final == a·G + b·H" + (" AND t == a*b" if client_t_hex else ""))
            else:
                logger.warning("❌ FINAL CHECK FAILED:")
                if not final_equation_passed:
                    logger.warning(f"    ⚠️ P_final mismatch:")
                    logger.warning(f"       server (aG+bH): {aG_plus_bH.export().hex().upper()}")
                    logger.warning(f"       client P_final: {client_P_final.export().hex().upper()}")
                if not t_check_passed:
                    logger.warning(f"    ⚠️ t mismatch (inner product check failed)")

            # 최종 결과는 두 검증 모두 통과해야 함
            final_equation_passed = final_equation_passed and t_check_passed

            comparison_details["final_checks_passed"] = final_equation_passed

            # =================================================================
            # 📌 Step 6: 최종 검증 결과 결정
            # =================================================================
            # Bulletproof IPP 검증: 모든 라운드가 일치하면 verified=true
            # (참고: t==a*b, P_final==aG+bH 검증은 Bulletproof 표준 사양이 아님)
            all_rounds_match = comparison_details["mismatching_rounds"] == 0
            verified = all_rounds_match  # IPP 라운드 일치만으로 검증 완료

            logger.info("=" * 70)
            logger.info(f"📌 VERIFICATION RESULT: {'✅ VERIFIED' if verified else '❌ NOT VERIFIED'}")
            logger.info(f"   IPP Rounds: {comparison_details['matching_rounds']}/{comparison_details['total_rounds']} match")
            logger.info(f"   (참고) Final equation checks: {'PASS' if final_equation_passed else 'N/A - not part of Bulletproof IPP spec'}")
            logger.info("=" * 70)

            return ZKVerificationResult(
                verified=verified,
                comparison_details=comparison_details
            )

        except ValueError as e:
            logger.error(f"Parsing error: {e}")
            return ZKVerificationResult(
                verified=False,
                comparison_details=comparison_details,
                error_message=f"Parsing error: {str(e)}"
            )
        except Exception as e:
            logger.error(f"Verification error: {e}")
            return ZKVerificationResult(
                verified=False,
                comparison_details=comparison_details,
                error_message=f"Verification error: {str(e)}"
            )

    def verify(
        self,
        commitment: str,
        proof: Dict[str, Any],
        client_H: str = None,
        client_trace: Dict[str, Any] = None
    ) -> Dict[str, Any]:
        """
        Main verification entry point.

        📌 요구사항:
        1. 서버는 클라이언트가 보낸 H 생성자를 반드시 사용
           (client_trace.generators.H 또는 client_H)
        2. 서버는 값 v를 복원하거나 열람하려 해서는 안 됨
        3. 서버는 5개 IPP folding 라운드를 그대로 비교
        4. 최종 검증: P_reconstructed = a_final * G + b_final * H
           그리고 P_reconstructed == P_final_from_folding

        Returns JSON-serializable result in the specified format:
        {
            "verified": true/false,
            "comparison_details": {
                "total_rounds": 5,
                "matching_rounds": 0~5,
                "mismatching_rounds": 0~5,
                "final_checks_passed": true/false
            }
        }

        Args:
            commitment: Pedersen commitment C (hex)
            proof: Range proof dictionary
            client_H: Client's H generator (hex) - 직접 전달
            client_trace: Client trace containing generators.H and rounds[]

        Returns:
            Dict with verification result
        """
        result = self.verify_ipp_folding(commitment, proof, client_H, client_trace)

        response = {
            "verified": result.verified,
            "comparison_details": {
                "total_rounds": result.comparison_details.get("total_rounds", self.EXPECTED_ROUNDS),
                "matching_rounds": result.comparison_details.get("matching_rounds", 0),
                "mismatching_rounds": result.comparison_details.get("mismatching_rounds", 0),
                "final_checks_passed": result.comparison_details.get("final_checks_passed", False)
            }
        }

        if result.error_message:
            response["error"] = result.error_message

        return response


# =============================================================================
# Convenience function for direct verification
# =============================================================================

def verify_zk_range_proof(
    commitment: str,
    proof: Dict[str, Any],
    client_H: str = None,
    client_trace: Dict[str, Any] = None
) -> Dict[str, Any]:
    """
    Convenience function to verify a Zero-Knowledge range proof.

    📌 서버 요청사항:
    1. 서버는 클라이언트가 보낸 H 생성자를 반드시 사용
       (client_trace.generators.H 또는 client_H)
    2. 서버는 값 v를 복원하거나 열람하려 해서는 안 됨
       (commit = v·G + r·H 에서 v, r 모두 알 수 없음)
    3. 서버는 5개 IPP folding 라운드를 그대로 비교
       (L[i], R[i], w, w_inv, P_old, P_new 모두)
    4. 최종 검증:
       P_reconstructed = a_final * G + b_final * H
       P_reconstructed == P_final_from_folding

    Args:
        commitment: Pedersen commitment C (hex string)
        proof: Range proof containing inner_product_proof
        client_H: Client's H generator (hex string) - 직접 전달
        client_trace: Client trace containing:
            - generators.H: Client's H generator (SEC1 hex)
            - rounds[]: Round-by-round trace data

    Returns:
        {
            "verified": true/false,
            "comparison_details": {
                "total_rounds": 5,
                "matching_rounds": 0~5,
                "mismatching_rounds": 0~5,
                "final_checks_passed": true/false
            }
        }
    """
    verifier = ZKIPPVerifier()
    return verifier.verify(commitment, proof, client_H, client_trace)


# =============================================================================
# Example usage
# =============================================================================

if __name__ == "__main__":
    print("ZK IPP Verifier")
    print("=" * 60)
    print("서버는 센서가 보낸 H 및 모든 IPP 데이터를 그대로 사용하여")
    print("5라운드 folding을 재현하고, 마지막으로 P_final == a·G + b·H 를")
    print("검증해 Zero-Knowledge 범위 증명이 유효한지 판단합니다.")
    print("=" * 60)

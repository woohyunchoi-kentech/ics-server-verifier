"""
Zero-Knowledge IPP Verification Endpoint

📌 서버 요청사항:
1. 서버는 클라이언트가 보낸 H 생성자를 반드시 사용 (client_trace.generators.H)
2. 서버는 값 v를 복원하거나 열람하려 해서는 안 됨
3. 서버는 클라이언트가 보낸 5개 IPP folding 라운드를 그대로 비교
4. 최종 검증: P_reconstructed = a_final * G + b_final * H
5. 디버그 로그: G_point, H_point, a*G, b*H, aG+bH, client_P_final, PASS/FAIL
"""
import time
from fastapi import APIRouter, Request, HTTPException
from loguru import logger

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from crypto.zk_ipp_verifier import ZKIPPVerifier, verify_zk_range_proof

router = APIRouter()


@router.post("/api/v1/verify/zk-ipp")
async def verify_zk_ipp(request: Request):
    """
    Zero-Knowledge IPP Verification Endpoint

    📌 서버 요청사항:
    1. 서버는 클라이언트가 보낸 H 생성자를 반드시 사용
       - client_trace.generators.H 에서 SEC1 compressed → EC point로 디코딩
       - 절대로 서버 측에서 H를 새로 생성하면 안 됨
    2. 서버는 값 v를 복원하거나 열람하려 해서는 안 됨
       - commit = v·G + r·H 에서 v, r 모두 알 수 없음
    3. 서버는 5개 IPP folding 라운드를 그대로 비교
       - bit_length = 32 → rounds = 5
       - L[i], R[i], w, w_inv, P_old, P_new 모두 비교
    4. 최종 검증:
       - P_reconstructed = a_final * G + b_final * H
       - P_reconstructed == P_final_from_folding

    Request Body:
    {
        "commitment": "02...",           // Pedersen commitment C (SEC1 hex)
        "proof": {
            "inner_product_proof": { ... }
        },
        "client_trace": {                // 클라이언트 IPP 트레이스
            "generators": {
                "H": "02...",            // 클라이언트 H (SEC1 hex) - 필수!
                "G": "02..."             // G (optional)
            },
            "rounds": [                  // 5개 라운드 데이터
                {
                    "round": 0,
                    "L": "02...",
                    "R": "02...",
                    "w": "...",
                    "w_inv": "...",
                    "P_old": "02...",
                    "P_new": "02..."
                },
                ...
            ],
            "final": {
                "a_final": "...",
                "b_final": "...",
                "P_final": "02..."
            }
        },
        "H": "02..."                     // 대체: 직접 H 전달 (client_trace 없을 때)
    }

    Response:
    {
        "verified": true/false,
        "comparison_details": {
            "total_rounds": 5,
            "matching_rounds": 0~5,
            "mismatching_rounds": 0~5,
            "final_checks_passed": true/false
        },
        "processing_time_ms": 12.345
    }
    """
    start_time = time.perf_counter()

    logger.info("=" * 60)
    logger.info("📌 ZK IPP Verification Request Received")
    logger.info("📌 주의: 서버는 v를 복원하거나 열람하면 안 됩니다!")
    logger.info("=" * 60)

    try:
        data = await request.json()

        # 🔍 [DEBUG] 전체 요청 payload 출력
        import json
        logger.info("=" * 70)
        logger.info("🔍 [DEBUG] 수신된 요청 payload 구조:")
        logger.info("=" * 70)
        logger.info(f"Top-level keys: {list(data.keys())}")

        # proof 구조 확인
        proof_data = data.get("proof", {})
        logger.info(f"proof keys: {list(proof_data.keys())}")
        ipp = proof_data.get("inner_product_proof", {})
        logger.info(f"inner_product_proof keys: {list(ipp.keys())}")
        logger.info(f"  L count: {len(ipp.get('L', []))}")
        logger.info(f"  R count: {len(ipp.get('R', []))}")
        logger.info(f"  w count: {len(ipp.get('w', []))}")
        logger.info(f"  w_inv count: {len(ipp.get('w_inv', []))}")
        logger.info(f"  rounds count: {len(ipp.get('rounds', []))}")

        # client_trace 구조 확인
        ct = data.get("client_trace")
        if ct:
            logger.info(f"client_trace keys: {list(ct.keys())}")
            ct_rounds = ct.get("rounds", [])
            logger.info(f"client_trace.rounds count: {len(ct_rounds)}")
            if ct_rounds:
                logger.info(f"client_trace.rounds[0] keys: {list(ct_rounds[0].keys())}")
                logger.info(f"  rounds[0].w: {ct_rounds[0].get('w', 'MISSING')[:32] if ct_rounds[0].get('w') else 'MISSING'}...")
                logger.info(f"  rounds[0].w_inv: {ct_rounds[0].get('w_inv', 'MISSING')[:32] if ct_rounds[0].get('w_inv') else 'MISSING'}...")
        else:
            logger.info("client_trace: None")

        logger.info("=" * 70)

        # Extract fields
        commitment = data.get("commitment")
        proof = data.get("proof", {})
        client_trace = data.get("client_trace")
        client_H = data.get("H")

        # H 추출: client_trace.generators.H 우선
        H_source = "none"
        if client_trace:
            generators = client_trace.get("generators", {})
            if generators.get("H"):
                H_source = "client_trace.generators.H"
                logger.info(f"📌 H loaded from: {H_source}")
        elif client_H:
            H_source = "H parameter"
            logger.info(f"📌 H loaded from: {H_source}")

        # Validate required fields
        if not commitment:
            logger.error("Missing commitment field")
            return {
                "verified": False,
                "error": "missing_commitment",
                "comparison_details": {
                    "total_rounds": 5,
                    "matching_rounds": 0,
                    "mismatching_rounds": 0,
                    "final_checks_passed": False
                },
                "processing_time_ms": round((time.perf_counter() - start_time) * 1000, 3)
            }

        if not proof:
            logger.error("Missing proof field")
            return {
                "verified": False,
                "error": "missing_proof",
                "comparison_details": {
                    "total_rounds": 5,
                    "matching_rounds": 0,
                    "mismatching_rounds": 0,
                    "final_checks_passed": False
                },
                "processing_time_ms": round((time.perf_counter() - start_time) * 1000, 3)
            }

        # H가 없으면 에러
        has_H = False
        if client_trace:
            generators = client_trace.get("generators", {})
            if generators.get("H"):
                has_H = True
        if client_H:
            has_H = True

        if not has_H:
            logger.error("❌ FATAL: No H generator provided!")
            logger.error("   Server MUST use client's H generator")
            logger.error("   Provide either client_trace.generators.H or H parameter")
            return {
                "verified": False,
                "error": "missing_H_generator",
                "comparison_details": {
                    "total_rounds": 5,
                    "matching_rounds": 0,
                    "mismatching_rounds": 0,
                    "final_checks_passed": False
                },
                "processing_time_ms": round((time.perf_counter() - start_time) * 1000, 3)
            }

        logger.info(f"Commitment: {commitment[:32]}...")
        logger.info(f"H source: {H_source}")
        logger.info("📌 Server uses client's H generator (NOT generating its own)")

        # Perform ZK verification
        result = verify_zk_range_proof(commitment, proof, client_H, client_trace)

        # Add processing time
        processing_time_ms = (time.perf_counter() - start_time) * 1000
        result["processing_time_ms"] = round(processing_time_ms, 3)

        # Log result
        if result["verified"]:
            logger.info("✅ ZK Verification PASSED")
            logger.info(f"  Total rounds: {result['comparison_details']['total_rounds']}")
            logger.info(f"  Matching rounds: {result['comparison_details']['matching_rounds']}")
            logger.info(f"  Final check: PASSED")
        else:
            logger.warning("❌ ZK Verification FAILED")
            if "error" in result:
                logger.warning(f"  Error: {result['error']}")

        logger.info(f"Processing time: {processing_time_ms:.3f}ms")
        logger.info("=" * 60)

        return result

    except Exception as e:
        processing_time_ms = (time.perf_counter() - start_time) * 1000
        logger.exception(f"ZK verification error: {e}")
        logger.info("=" * 60)

        return {
            "verified": False,
            "error": str(e),
            "comparison_details": {
                "total_rounds": 5,
                "matching_rounds": 0,
                "mismatching_rounds": 0,
                "final_checks_passed": False
            },
            "processing_time_ms": round(processing_time_ms, 3)
        }


@router.post("/api/v1/verify/zk-ipp/trace-compare")
async def verify_zk_ipp_trace_compare(request: Request):
    """
    ZK IPP Trace Comparison Endpoint

    Compare client's IPP trace with server's recomputation.

    Request Body:
    {
        "commitment": "02...",
        "proof": { ... },
        "H": "02...",
        "client_trace": {
            "rounds": [
                {
                    "round": 0,
                    "L": "02...",
                    "R": "02...",
                    "w": "...",
                    "w_inv": "...",
                    "P_old": "02...",
                    "P_new": "02..."
                },
                ...
            ],
            "final": {
                "P_expected": "02...",
                "final_a": "...",
                "final_b": "..."
            }
        }
    }

    Response includes detailed round-by-round comparison.
    """
    start_time = time.perf_counter()

    logger.info("=" * 60)
    logger.info("ZK IPP Trace Comparison Request Received")
    logger.info("=" * 60)

    try:
        data = await request.json()

        commitment = data.get("commitment")
        proof = data.get("proof")
        client_H = data.get("H")
        client_trace = data.get("client_trace", {})

        if not all([commitment, proof, client_H]):
            return {
                "verified": False,
                "error": "missing_required_fields",
                "comparison_details": {
                    "total_rounds": 5,
                    "matching_rounds": 0,
                    "mismatching_rounds": 0,
                    "final_checks_passed": False
                },
                "processing_time_ms": round((time.perf_counter() - start_time) * 1000, 3)
            }

        # Use the verifier
        verifier = ZKIPPVerifier()
        result = verifier.verify_ipp_folding(commitment, proof, client_H)

        # Build response
        response = {
            "verified": result.verified,
            "comparison_details": {
                "total_rounds": result.comparison_details.get("total_rounds", 5),
                "matching_rounds": result.comparison_details.get("matching_rounds", 0),
                "mismatching_rounds": result.comparison_details.get("mismatching_rounds", 0),
                "final_checks_passed": result.comparison_details.get("final_checks_passed", False)
            },
            "round_details": result.comparison_details.get("round_details", []),
            "processing_time_ms": round((time.perf_counter() - start_time) * 1000, 3)
        }

        if result.error_message:
            response["error"] = result.error_message

        logger.info(f"Trace comparison complete: verified={result.verified}")
        logger.info("=" * 60)

        return response

    except Exception as e:
        processing_time_ms = (time.perf_counter() - start_time) * 1000
        logger.exception(f"Trace comparison error: {e}")
        logger.info("=" * 60)

        return {
            "verified": False,
            "error": str(e),
            "comparison_details": {
                "total_rounds": 5,
                "matching_rounds": 0,
                "mismatching_rounds": 0,
                "final_checks_passed": False
            },
            "processing_time_ms": round(processing_time_ms, 3)
        }

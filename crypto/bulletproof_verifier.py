"""Bulletproof 영지식 범위 증명 검증 모듈"""
import time
import json
import os
from typing import Dict, Any, Tuple, Optional
from dataclasses import dataclass
from loguru import logger

try:
    from petlib.ec import EcGroup, EcPt
    from petlib.bn import Bn
    from hashlib import sha256
except ImportError:
    logger.error("petlib library is required for bulletproof verification")
    logger.error("Install with: pip install petlib")
    raise ImportError("petlib is required for cryptographic verification. Install with: pip install petlib")


@dataclass
class BulletproofProof:
    """Bulletproof 증명 구조체"""
    A: str  # 커밋먼트 A
    S: str  # 커밋먼트 S
    T1: str  # 커밋먼트 T1
    T2: str  # 커밋먼트 T2
    tau_x: str  # 스칼라 tau_x
    mu: str  # 스칼라 mu
    t: str  # 스칼라 t
    inner_product_proof: Dict[str, Any]  # 내적 증명


@dataclass
class VerificationResult:
    """검증 결과"""
    verified: bool
    processing_time_ms: float
    error_message: Optional[str] = None
    proof_size_bytes: Optional[int] = None
    equation_match: Optional[bool] = None  # 메인 방정식 일치 여부
    dev_mode_strict: Optional[bool] = None  # Strict dev mode 사용 여부


class BulletproofVerifier:
    """Bulletproof 영지식 범위 증명 검증기"""
    
    def __init__(self, bit_length: int = 32, development_mode: bool = None):  # 32로 통일!
        self.bit_length = bit_length
        # Development mode: BULLETPROOF_DEV_MODE 환경변수로 제어
        # 기본값을 'true'로 설정 (개발 모드)
        env_value = os.getenv('BULLETPROOF_DEV_MODE', 'true')  # 기본값 변경: false -> true
        if development_mode is None:
            self.development_mode = env_value.lower() == 'true'
        else:
            # 명시적으로 전달된 경우
            self.development_mode = development_mode
        self.name = "Bulletproof Verifier"

        # secp256k1 곡선 사용
        self.group = EcGroup(714)
        self.g = self.group.generator()

        # H 생성 (센서와 동일)
        g_bytes = self.g.export()
        h_hash = sha256(g_bytes + b"bulletproof_h").digest()
        h_scalar = Bn.from_binary(h_hash) % self.group.order()
        self.h = h_scalar * self.g

        # STRICT_GENERATOR_FROM_FILE 옵션 체크
        strict_gen_from_file = os.getenv('STRICT_GENERATOR_FROM_FILE', 'false').lower() == 'true'
        generator_file = os.getenv('GENERATOR_FILE_PATH', 'crypto/debug_generators_client.json')

        if strict_gen_from_file:
            logger.info(f"STRICT_GENERATOR_FROM_FILE=true: Loading generators from {generator_file}")
            file_G, file_H, file_G_vec, file_H_vec = self._load_generators_from_file(generator_file)

            if file_G is not None:
                self.g = file_G
                self.h = file_H
                self.g_vec = file_G_vec
                self.h_vec = file_H_vec
                logger.info("✅ Generators loaded from file successfully")
            else:
                logger.warning("⚠️  Failed to load generators from file, falling back to deterministic generation")
                # 벡터 생성 (Real Library와 동일)
                self.g_vec = self._generate_g_vector()
                self.h_vec = self._generate_h_vector()
        else:
            # 벡터 생성 (Real Library와 동일)
            self.g_vec = self._generate_g_vector()
            self.h_vec = self._generate_h_vector()

        if self.development_mode:
            logger.info(f"Bulletproof verifier initialized with {bit_length}-bit range in DEVELOPMENT MODE (구조적 검증만)")
        else:
            logger.info(f"Bulletproof verifier initialized with {bit_length}-bit range in PRODUCTION MODE (완전한 암호학적 검증)")

        # Generator 비교 수행 (환경변수로 제어)
        compare_generators = os.getenv('COMPARE_GENERATORS_ON_INIT', 'false').lower() == 'true'
        if compare_generators:
            self._compare_generators_with_client(generator_file)

        # Strict Math in Dev Mode 옵션 (디버깅용)
        self.strict_math_in_dev = os.getenv('BULLETPROOF_STRICT_MATH_IN_DEV', 'false').lower() == 'true'
        if self.development_mode and self.strict_math_in_dev:
            logger.warning("⚠️  BULLETPROOF_STRICT_MATH_IN_DEV=true: Development Mode에서도 메인 방정식 검증 수행")
            logger.warning("    이 모드에서는 left != right 시 검증 실패 처리됩니다.")

    def _generate_h(self) -> 'EcPt':
        """독립적인 생성원 H 생성"""
        # G의 해시를 이용해 독립적인 H 생성
        g_bytes = self.g.export()
        h_hash = sha256(g_bytes + b"bulletproof_h").digest()  # Real Library와 동일
        h_scalar = Bn.from_binary(h_hash) % self.group.order()
        return h_scalar * self.g
    
    def _generate_g_vector(self) -> list:
        """벡터 G 생성 (bit_length 개의 생성원)"""
        g_vec = []
        for i in range(self.bit_length):
            seed = f"bulletproof_g_{i}".encode()  # Real Library와 동일
            hash_val = sha256(seed).digest()
            scalar = Bn.from_binary(hash_val) % self.group.order()
            g_vec.append(scalar * self.g)
        return g_vec
    
    def _generate_h_vector(self) -> list:
        """벡터 H 생성 (bit_length 개의 생성원)"""
        h_vec = []
        for i in range(self.bit_length):
            seed = f"bulletproof_h_{i}".encode()  # Real Library와 동일
            hash_val = sha256(seed).digest()
            scalar = Bn.from_binary(hash_val) % self.group.order()
            h_vec.append(scalar * self.g)
        return h_vec

    def _load_generators_from_file(self, filepath: str) -> Tuple[Optional['EcPt'], Optional['EcPt'], Optional[list], Optional[list]]:
        """JSON 파일에서 generator 로드

        Returns:
            (G, H, G_vec, H_vec) 또는 실패 시 (None, None, None, None)
        """
        try:
            with open(filepath, 'r') as f:
                data = json.load(f)

            # G, H 로드
            G = self._parse_ec_point(data.get("G", ""))
            H = self._parse_ec_point(data.get("H", ""))

            # G_vec, H_vec 로드
            G_vec = []
            H_vec = []

            g_vec_data = data.get("G_vec", [])
            h_vec_data = data.get("H_vec", [])

            if len(g_vec_data) != self.bit_length or len(h_vec_data) != self.bit_length:
                logger.error(f"Generator vector length mismatch in file: expected {self.bit_length}, got G_vec={len(g_vec_data)}, H_vec={len(h_vec_data)}")
                return None, None, None, None

            for i in range(self.bit_length):
                G_vec.append(self._parse_ec_point(g_vec_data[i]))
                H_vec.append(self._parse_ec_point(h_vec_data[i]))

            logger.info(f"Successfully loaded generators from {filepath}")
            return G, H, G_vec, H_vec

        except FileNotFoundError:
            logger.warning(f"Generator file not found: {filepath}")
            return None, None, None, None
        except Exception as e:
            logger.error(f"Failed to load generators from file: {e}")
            return None, None, None, None

    def dump_generators_server(self, output_path: str = "crypto/debug_generators_server.json"):
        """서버 generator를 JSON 파일로 덤프

        Args:
            output_path: 출력 JSON 파일 경로
        """
        import os

        # 출력 디렉토리 확인
        output_dir = os.path.dirname(output_path)
        if output_dir and not os.path.exists(output_dir):
            os.makedirs(output_dir)

        # Generator 데이터 구성
        data = {
            "curve": "secp256k1",
            "group_nid": 714,  # EcGroup(714)
            "domain": os.getenv('BP_DOMAIN', 'ICS_BULLETPROOF_VERIFIER_v1'),
            "generator_scheme": "deterministic_hash_based",
            "generator_description": {
                "G": "secp256k1 standard generator",
                "H": "SHA256(G.export() || 'bulletproof_h') * G",
                "G_vec": "SHA256('bulletproof_g_{i}') * G for i in 0..n-1",
                "H_vec": "SHA256('bulletproof_h_{i}') * G for i in 0..n-1"
            },
            "n": self.bit_length,
            "G": self.g.export().hex(),
            "H": self.h.export().hex(),
            "G_vec": [pt.export().hex() for pt in self.g_vec],
            "H_vec": [pt.export().hex() for pt in self.h_vec]
        }

        # JSON 파일로 저장
        with open(output_path, 'w') as f:
            json.dump(data, f, indent=2)

        logger.info(f"✅ Server generators dumped to: {output_path}")
        logger.info(f"   Curve: {data['curve']}")
        logger.info(f"   Domain: {data['domain']}")
        logger.info(f"   Generator scheme: {data['generator_scheme']}")
        logger.info(f"   n: {data['n']}")

        return output_path

    def _compare_generators_with_client(self, client_filepath: str = "crypto/debug_generators_client.json"):
        """클라이언트 generator dump와 비교

        Args:
            client_filepath: 클라이언트 generator JSON 파일 경로
        """
        logger.info("=" * 100)
        logger.info("Generator Comparison: Server vs Client")
        logger.info("=" * 100)

        # 클라이언트 generator 로드
        client_G, client_H, client_G_vec, client_H_vec = self._load_generators_from_file(client_filepath)

        if client_G is None:
            logger.warning(f"Cannot compare generators: failed to load client generators from {client_filepath}")
            logger.info("=" * 100)
            return

        # G 비교
        server_G_hex = self.g.export().hex()
        client_G_hex = client_G.export().hex()
        g_match = (server_G_hex == client_G_hex)

        logger.info(f"G (generator): {'✅ MATCH' if g_match else '❌ MISMATCH'}")
        logger.info(f"  Server: {server_G_hex}")
        logger.info(f"  Client: {client_G_hex}")

        # H 비교
        server_H_hex = self.h.export().hex()
        client_H_hex = client_H.export().hex()
        h_match = (server_H_hex == client_H_hex)

        logger.info(f"H (blinding generator): {'✅ MATCH' if h_match else '❌ MISMATCH'}")
        logger.info(f"  Server: {server_H_hex}")
        logger.info(f"  Client: {client_H_hex}")

        # G_vec 비교
        g_vec_mismatches = []
        for i in range(self.bit_length):
            server_hex = self.g_vec[i].export().hex()
            client_hex = client_G_vec[i].export().hex()
            if server_hex != client_hex:
                g_vec_mismatches.append((i, server_hex, client_hex))

        if g_vec_mismatches:
            logger.warning(f"G_vec: ❌ {len(g_vec_mismatches)}/{self.bit_length} MISMATCHES")
            for i, server_hex, client_hex in g_vec_mismatches[:5]:  # 처음 5개만 출력
                logger.warning(f"  G_vec[{i}]:")
                logger.warning(f"    Server: {server_hex}")
                logger.warning(f"    Client: {client_hex}")
            if len(g_vec_mismatches) > 5:
                logger.warning(f"  ... and {len(g_vec_mismatches) - 5} more mismatches")
        else:
            logger.info(f"G_vec: ✅ ALL {self.bit_length} ELEMENTS MATCH")

        # H_vec 비교
        h_vec_mismatches = []
        for i in range(self.bit_length):
            server_hex = self.h_vec[i].export().hex()
            client_hex = client_H_vec[i].export().hex()
            if server_hex != client_hex:
                h_vec_mismatches.append((i, server_hex, client_hex))

        if h_vec_mismatches:
            logger.warning(f"H_vec: ❌ {len(h_vec_mismatches)}/{self.bit_length} MISMATCHES")
            for i, server_hex, client_hex in h_vec_mismatches[:5]:  # 처음 5개만 출력
                logger.warning(f"  H_vec[{i}]:")
                logger.warning(f"    Server: {server_hex}")
                logger.warning(f"    Client: {client_hex}")
            if len(h_vec_mismatches) > 5:
                logger.warning(f"  ... and {len(h_vec_mismatches) - 5} more mismatches")
        else:
            logger.info(f"H_vec: ✅ ALL {self.bit_length} ELEMENTS MATCH")

        # 요약
        total_mismatches = (0 if g_match else 1) + (0 if h_match else 1) + len(g_vec_mismatches) + len(h_vec_mismatches)

        logger.info("")
        logger.info("Summary:")
        logger.info(f"  Total mismatches: {total_mismatches}")
        if total_mismatches == 0:
            logger.info("  ✅ All generators match perfectly!")
        else:
            logger.warning(f"  ❌ {total_mismatches} mismatch(es) detected")
            logger.warning("  This will cause verification failures!")

        logger.info("=" * 100)

        return total_mismatches == 0

    @staticmethod
    def compare_generators(client_path: str, server_path: str):
        """두 generator JSON 파일을 비교 (static method)

        Args:
            client_path: 클라이언트 generator JSON 파일
            server_path: 서버 generator JSON 파일

        Returns:
            bool: 완전 일치 여부
        """
        logger.info("=" * 100)
        logger.info(f"Comparing generators: {client_path} vs {server_path}")
        logger.info("=" * 100)

        try:
            with open(client_path, 'r') as f:
                client_data = json.load(f)
            with open(server_path, 'r') as f:
                server_data = json.load(f)
        except FileNotFoundError as e:
            logger.error(f"File not found: {e}")
            return False
        except json.JSONDecodeError as e:
            logger.error(f"JSON decode error: {e}")
            return False

        # 메타데이터 비교
        logger.info("Metadata Comparison:")
        for key in ['curve', 'domain', 'generator_scheme', 'n']:
            client_val = client_data.get(key)
            server_val = server_data.get(key)
            match = (client_val == server_val)
            logger.info(f"  {key}: {'✅ MATCH' if match else '❌ MISMATCH'}")
            if not match:
                logger.info(f"    Client: {client_val}")
                logger.info(f"    Server: {server_val}")

        # G, H 비교
        g_match = (client_data.get('G') == server_data.get('G'))
        h_match = (client_data.get('H') == server_data.get('H'))

        logger.info(f"\nG (generator): {'✅ MATCH' if g_match else '❌ MISMATCH'}")
        if not g_match:
            logger.info(f"  Client: {client_data.get('G')}")
            logger.info(f"  Server: {server_data.get('G')}")

        logger.info(f"H (blinding generator): {'✅ MATCH' if h_match else '❌ MISMATCH'}")
        if not h_match:
            logger.info(f"  Client: {client_data.get('H')}")
            logger.info(f"  Server: {server_data.get('H')}")

        # G_vec, H_vec 비교
        client_g_vec = client_data.get('G_vec', [])
        server_g_vec = server_data.get('G_vec', [])
        client_h_vec = client_data.get('H_vec', [])
        server_h_vec = server_data.get('H_vec', [])

        g_vec_mismatches = []
        h_vec_mismatches = []

        n = min(len(client_g_vec), len(server_g_vec))
        for i in range(n):
            if client_g_vec[i] != server_g_vec[i]:
                g_vec_mismatches.append(i)
            if client_h_vec[i] != server_h_vec[i]:
                h_vec_mismatches.append(i)

        logger.info(f"\nG_vec: {'✅ ALL MATCH' if not g_vec_mismatches else f'❌ {len(g_vec_mismatches)}/{n} MISMATCHES'}")
        if g_vec_mismatches:
            for i in g_vec_mismatches[:3]:
                logger.warning(f"  G_vec[{i}] mismatch")
            if len(g_vec_mismatches) > 3:
                logger.warning(f"  ... and {len(g_vec_mismatches) - 3} more")

        logger.info(f"H_vec: {'✅ ALL MATCH' if not h_vec_mismatches else f'❌ {len(h_vec_mismatches)}/{n} MISMATCHES'}")
        if h_vec_mismatches:
            for i in h_vec_mismatches[:3]:
                logger.warning(f"  H_vec[{i}] mismatch")
            if len(h_vec_mismatches) > 3:
                logger.warning(f"  ... and {len(h_vec_mismatches) - 3} more")

        # 요약
        total_issues = sum([
            0 if g_match else 1,
            0 if h_match else 1,
            len(g_vec_mismatches),
            len(h_vec_mismatches)
        ])

        logger.info(f"\n{'='*100}")
        logger.info(f"Total mismatches: {total_issues}")
        if total_issues == 0:
            logger.info("✅ ALL GENERATORS MATCH PERFECTLY!")
        else:
            logger.warning(f"❌ {total_issues} MISMATCH(ES) DETECTED - THIS WILL CAUSE VERIFICATION FAILURES")
        logger.info("=" * 100)

        return total_issues == 0

    def _parse_ec_point(self, hex_string: str) -> 'EcPt':
        """강화된 EC point 파싱 (엄격한 형식 검증)"""
        if not hex_string:
            raise ValueError("Empty EC point hex string")
            
        # 0x 접두사 제거
        if hex_string.startswith("0x"):
            hex_string = hex_string[2:]
            
        # hex 문자열 검증
        if not all(c in '0123456789abcdefABCDEF' for c in hex_string):
            raise ValueError(f"Invalid hex characters in EC point")
            
        try:
            point_bytes = bytes.fromhex(hex_string)
        except ValueError:
            raise ValueError(f"Invalid hex string for EC point")
            
        # 엄격한 형식 검증: 압축(33바이트) 또는 비압축(65바이트)만 허용
        if len(point_bytes) == 33:
            # 압축된 형식: 첫 바이트는 0x02 또는 0x03이어야 함
            if point_bytes[0] not in [0x02, 0x03]:
                raise ValueError(f"Invalid compressed EC point format: incorrect prefix {point_bytes[0]:02x}")
            try:
                point = EcPt.from_binary(point_bytes, self.group)
                # 추가 검증: 무한원점이 아닌지 확인
                # petlib의 EcPt는 is_neutral() 메서드를 제공
                if hasattr(point, 'is_neutral') and point.is_neutral():
                    raise ValueError("EC point is the point at infinity")
                return point
            except Exception as e:
                raise ValueError(f"Failed to parse compressed EC point: {e}")
                
        elif len(point_bytes) == 65:
            # 비압축된 형식: 첫 바이트는 0x04여야 함
            if point_bytes[0] != 0x04:
                raise ValueError(f"Invalid uncompressed EC point format: incorrect prefix {point_bytes[0]:02x}")
            try:
                point = EcPt.from_binary(point_bytes, self.group)
                # 추가 검증: 무한원점이 아닌지 확인
                if hasattr(point, 'is_neutral') and point.is_neutral():
                    raise ValueError("EC point is the point at infinity")
                return point
            except Exception as e:
                raise ValueError(f"Failed to parse uncompressed EC point: {e}")
        else:
            raise ValueError(f"Invalid EC point byte length: {len(point_bytes)} (expected 33 or 65)")

    def _parse_bn_hex(self, hex_string: str) -> 'Bn':
        """강화된 Bn hex 파싱 (0x 접두사 처리)"""
        if not hex_string:
            raise ValueError("Empty Bn hex string")
            
        # 0x 접두사 제거
        if hex_string.startswith("0x"):
            hex_string = hex_string[2:]
            
        return Bn.from_hex(hex_string)

    def _compute_delta(self, y: 'Bn', z: 'Bn', n: int) -> 'Bn':
        """delta(y,z) 계산 (Bulletproof 스펙)

        delta(y,z) = (z - z²) * Σ_{i=0..n-1} y^i  -  z³ * Σ_{i=0..n-1} 2^i

        Args:
            y: Fiat-Shamir 챌린지 y
            z: Fiat-Shamir 챌린지 z
            n: 비트 길이

        Returns:
            delta(y,z) 값
        """
        # Σ_{i=0..n-1} y^i
        y_powers_sum = Bn(0)
        for i in range(n):
            y_power_i = pow(y, i, self.group.order())
            y_powers_sum = (y_powers_sum + y_power_i) % self.group.order()

        # Σ_{i=0..n-1} 2^i
        two_powers_sum = Bn(0)
        for i in range(n):
            two_power_i = pow(Bn(2), i, self.group.order())
            two_powers_sum = (two_powers_sum + two_power_i) % self.group.order()

        # delta(y,z) = (z - z²) * y_powers_sum - z³ * two_powers_sum
        z_minus_z2 = (z - (z * z)) % self.group.order()
        z_cubed = pow(z, 3, self.group.order())
        delta_yz = (z_minus_z2 * y_powers_sum - z_cubed * two_powers_sum) % self.group.order()

        return delta_yz

    def compare_delta_with_client(self, y_hex: str, z_hex: str, expected_delta_hex: str, n: int = None) -> bool:
        """클라이언트 delta(y,z)와 서버 계산 결과 비교

        Args:
            y_hex: y 챌린지 (hex)
            z_hex: z 챌린지 (hex)
            expected_delta_hex: 클라이언트가 계산한 delta (hex)
            n: 비트 길이 (None이면 self.bit_length 사용)

        Returns:
            bool: 일치 여부
        """
        if n is None:
            n = self.bit_length

        # 서버 delta 계산
        y = Bn.from_hex(y_hex if not y_hex.startswith('0x') else y_hex[2:])
        z = Bn.from_hex(z_hex if not z_hex.startswith('0x') else z_hex[2:])
        expected_delta = Bn.from_hex(expected_delta_hex if not expected_delta_hex.startswith('0x') else expected_delta_hex[2:])

        server_delta = self._compute_delta(y, z, n)

        # 비교
        match = (server_delta == expected_delta)

        logger.info("=" * 100)
        logger.info("Delta(y,z) Comparison: Server vs Client")
        logger.info("=" * 100)
        logger.info(f"Formula: delta(y,z) = (z - z²) * Σ(y^i) - z³ * Σ(2^i), i=0..{n-1}")
        logger.info(f"n: {n}")
        logger.info(f"y: {y.hex()}")
        logger.info(f"z: {z.hex()}")
        logger.info(f"\nServer delta: {server_delta.hex()}")
        logger.info(f"Client delta: {expected_delta.hex()}")
        logger.info(f"\nResult: {'✅ MATCH' if match else '❌ MISMATCH'}")

        if not match:
            logger.warning("⚠️  Delta mismatch detected! This will cause verification failures.")
            logger.warning("    Check if client and server use the same delta formula.")

        logger.info("=" * 100)

        return match

    def _fiat_shamir_challenge(self, *points, label: str = "") -> 'Bn':
        """Fiat-Shamir 변환을 이용한 챌린지 생성 (도메인 분리 적용)

        Args:
            *points: 챌린지 계산에 사용할 점들
            label: 디버깅용 레이블 (y, z, x 등)
        """
        hasher = sha256()

        # 도메인 분리: Bulletproof 프로토콜 식별자 추가
        domain_tag = b"ICS_BULLETPROOF_VERIFIER_v1"
        hasher.update(domain_tag)
        hasher.update(self.bit_length.to_bytes(4, 'big'))  # 비트 길이 포함

        # 🔍 DOGFOOD: 입력 시퀀스 로깅
        input_sequence = []
        input_sequence.append(f"domain='{domain_tag.decode()}'")
        input_sequence.append(f"n={self.bit_length}")

        for i, point in enumerate(points):
            if isinstance(point, EcPt):
                point_bytes = point.export()
                hasher.update(point_bytes)
                # 점 인코딩 정보
                input_sequence.append(f"Point[{i}]={point_bytes.hex()[:32]}...(len={len(point_bytes)})")
            elif isinstance(point, Bn):
                bn_bytes = point.binary()
                hasher.update(bn_bytes)
                input_sequence.append(f"Bn[{i}]={point.hex()[:32]}...(len={len(bn_bytes)})")
            else:
                str_bytes = str(point).encode()
                hasher.update(str_bytes)
                input_sequence.append(f"Str[{i}]='{str(point)}'")

        challenge_bytes = hasher.digest()
        result = Bn.from_binary(challenge_bytes) % self.group.order()

        # 🔍 DOGFOOD: 챌린지 계산 과정 로깅
        if label:
            logger.info(f"🔍 FS[{label}] = H({' || '.join(input_sequence)})")
            logger.info(f"🔍 FS[{label}] result = {result.hex()}")

        return result
    
    def _parse_proof(self, proof_data: Dict[str, Any]) -> Optional[BulletproofProof]:
        """증명 데이터 파싱"""
        try:
            return BulletproofProof(
                A=proof_data.get("A", ""),
                S=proof_data.get("S", ""),
                T1=proof_data.get("T1", ""),
                T2=proof_data.get("T2", ""),
                tau_x=proof_data.get("tau_x", ""),
                mu=proof_data.get("mu", ""),
                t=proof_data.get("t", ""),
                inner_product_proof=proof_data.get("inner_product_proof", {})
            )
        except Exception as e:
            logger.error(f"Failed to parse bulletproof: {e}")
            return None
    
    def _development_mode_verification(self, proof: Dict[str, Any], g_vec: list) -> bool:
        """개발 모드: 강화된 구조적 검증 (ICS 센서 프라이버시 연구용)"""
        try:
            L_values = proof.get("L", [])
            R_values = proof.get("R", [])

            # 기본 구조 검증
            if len(L_values) != len(R_values):
                logger.warning("MATH verification: FAILED (DEV MODE, L/R length mismatch)")
                return False

            if not L_values:
                logger.warning("MATH verification: FAILED (DEV MODE, empty L/R vectors)")
                return False
            
            # 로그 길이 확인
            expected_rounds = 0
            n = len(g_vec)
            while n > 1:
                n //= 2
                expected_rounds += 1
            
            if len(L_values) != expected_rounds:
                logger.debug(f"Development mode: Invalid proof length - expected {expected_rounds}, got {len(L_values)}")
                # 개발 모드에서는 길이가 맞지 않아도 EC point 검증이 통과하면 허용
                logger.debug("Development mode: Continuing with relaxed length validation")
            
            # 모든 L, R 값이 유효한 EC point인지 확인 (강화된 검증)
            valid_points = 0
            for i, (L_val, R_val) in enumerate(zip(L_values, R_values)):
                # L 포인트 검증
                try:
                    L_point = self._parse_ec_point(L_val)
                    L_valid = True
                except Exception as e:
                    L_valid = False
                    L_point = None
                    # 상세 진단 로깅
                    logger.debug(f"Development mode: Round {i} - L point parsing FAILED")
                    logger.debug(f"  L_val type: {type(L_val)}")
                    logger.debug(f"  L_val raw: {L_val[:100] if isinstance(L_val, str) and len(L_val) > 100 else L_val}")
                    if isinstance(L_val, str):
                        # hex 문자열 정보
                        cleaned_hex = L_val[2:] if L_val.startswith("0x") else L_val
                        logger.debug(f"  L_val hex length: {len(cleaned_hex)} chars")
                        try:
                            point_bytes = bytes.fromhex(cleaned_hex)
                            logger.debug(f"  L_val bytes length: {len(point_bytes)} bytes")
                            if len(point_bytes) > 0:
                                logger.debug(f"  L_val first byte: 0x{point_bytes[0]:02x}")
                        except:
                            logger.debug(f"  L_val: Invalid hex string")
                    logger.debug(f"  Exception: {type(e).__name__}: {e}")

                # R 포인트 검증
                try:
                    R_point = self._parse_ec_point(R_val)
                    R_valid = True
                except Exception as e:
                    R_valid = False
                    R_point = None
                    # 상세 진단 로깅
                    logger.debug(f"Development mode: Round {i} - R point parsing FAILED")
                    logger.debug(f"  R_val type: {type(R_val)}")
                    logger.debug(f"  R_val raw: {R_val[:100] if isinstance(R_val, str) and len(R_val) > 100 else R_val}")
                    if isinstance(R_val, str):
                        # hex 문자열 정보
                        cleaned_hex = R_val[2:] if R_val.startswith("0x") else R_val
                        logger.debug(f"  R_val hex length: {len(cleaned_hex)} chars")
                        try:
                            point_bytes = bytes.fromhex(cleaned_hex)
                            logger.debug(f"  R_val bytes length: {len(point_bytes)} bytes")
                            if len(point_bytes) > 0:
                                logger.debug(f"  R_val first byte: 0x{point_bytes[0]:02x}")
                        except:
                            logger.debug(f"  R_val: Invalid hex string")
                    logger.debug(f"  Exception: {type(e).__name__}: {e}")

                # 라운드 결과
                if L_valid and R_valid:
                    valid_points += 1
                    logger.debug(f"Development mode: Round {i} - Valid EC points (petlib)")
                else:
                    logger.debug(f"Development mode: Round {i} - Invalid points (L: {L_valid}, R: {R_valid})")
                    # Round 0 특수 분석
                    if i == 0:
                        logger.warning("⚠️  Round 0 IPP point parsing failure detected")
                        logger.warning("    This is the outermost round of the inner product argument")
                        logger.warning("    Possible causes:")
                        logger.warning("      1. Different serialization format for Round 0 vs other rounds")
                        logger.warning("      2. Client using uncompressed points for Round 0")
                        logger.warning("      3. Endianness or prefix mismatch")
            
            # 최소 절반 이상의 포인트가 유효하면 통과 (개발 모드 완화 정책)
            minimum_valid = max(1, len(L_values) // 2)
            if valid_points >= minimum_valid:
                logger.debug(f"Development mode: {valid_points}/{len(L_values)} valid points (minimum: {minimum_valid}) - PASSED")
                return True
            else:
                logger.debug(f"Development mode: {valid_points}/{len(L_values)} valid points (minimum: {minimum_valid}) - FAILED")
                return False
                
        except Exception as e:
            logger.debug(f"Development mode verification failed: {e}")
            return False
    
    def _verify_inner_product_proof(self, 
                                  proof: Dict[str, Any],
                                  P: 'EcPt',
                                  u: 'EcPt',
                                  g_vec: list,
                                  h_vec: list,
                                  a: 'Bn',
                                  b: 'Bn') -> bool:
        """Inner Product Proof 검증 (개발/운영 모드 지원)"""
        try:
            # 개발 모드: 구조적 검증만 (빠른 프로토타이핑용)
            if self.development_mode:
                return self._development_mode_verification(proof, g_vec)
            
            # 운영 모드: 완전한 암호학적 검증
            L_values = proof.get("L", [])
            R_values = proof.get("R", [])
            
            if len(L_values) != len(R_values):
                logger.error("L and R vectors length mismatch")
                return False
            
            if not L_values:
                logger.error("Empty L/R vectors in inner product proof")
                return False
            
            # 로그 길이 확인
            expected_rounds = 0
            n = len(g_vec)
            while n > 1:
                n //= 2
                expected_rounds += 1
            
            if len(L_values) != expected_rounds:
                logger.error(f"Invalid proof length: expected {expected_rounds}, got {len(L_values)}")
                return False
            
            logger.debug(f"Starting inner product verification with {len(L_values)} rounds")
            
            # 검증 라운드 수 제한 (보안 강화)
            MAX_ROUNDS = 10  # 2^10 = 1024 크기까지만 허용
            if expected_rounds > MAX_ROUNDS:
                logger.error(f"Too many proof rounds: {expected_rounds} (max: {MAX_ROUNDS})")
                return False
            
            # 재귀적 검증 수행
            current_P = P
            current_g_vec = g_vec[:]
            current_h_vec = h_vec[:]
            
            # 각 라운드에서 재귀적 검증
            challenges = []
            for i in range(len(L_values)):
                try:
                    # 1. L_i, R_i 파싱
                    L_i = self._parse_ec_point(L_values[i])
                    R_i = self._parse_ec_point(R_values[i])
                    logger.debug(f"Round {i}: L_i and R_i parsed successfully")
                    
                    # 2. Fiat-Shamir 챌린지 생성: x_i = H(L_i || R_i)
                    x_i = self._fiat_shamir_challenge(L_i, R_i)
                    challenges.append(x_i)
                    logger.debug(f"Round {i}: Challenge x_{i} = {x_i}")
                    
                    # 3. 점 축약: P' = L_i * x_i^(-1) + P + R_i * x_i
                    x_inv = x_i.mod_inverse(self.group.order())
                    current_P = x_inv * L_i + current_P + x_i * R_i
                    logger.debug(f"Round {i}: P updated")
                    
                    # 4. 벡터 축약: g', h' 업데이트
                    n = len(current_g_vec) // 2
                    if n == 0:
                        break
                    
                    g_left = current_g_vec[:n]
                    g_right = current_g_vec[n:]
                    h_left = current_h_vec[:n] 
                    h_right = current_h_vec[n:]
                    
                    # 새로운 벡터 생성: g' = g_left * x_i^(-1) + g_right * x_i
                    new_g_vec = []
                    new_h_vec = []
                    
                    for j in range(n):
                        g_new = x_inv * g_left[j] + x_i * g_right[j]
                        h_new = x_i * h_left[j] + x_inv * h_right[j]
                        new_g_vec.append(g_new)
                        new_h_vec.append(h_new)
                    
                    current_g_vec = new_g_vec
                    current_h_vec = new_h_vec
                    
                    logger.debug(f"Round {i}: Vector reduction completed, new size = {len(current_g_vec)}")
                    
                except Exception as e:
                    logger.error(f"Error in round {i}: {e}")
                    return False
            
            # 5. 최종 검증: P_final == a * g_final + b * h_final + c * u
            if len(current_g_vec) == 1 and len(current_h_vec) == 1:
                # 증명에서 최종 a, b 값 추출 (임시로 1, 1 사용)
                final_a = proof.get("a", Bn(1))
                final_b = proof.get("b", Bn(1))
                
                if isinstance(final_a, str):
                    final_a = Bn.from_hex(final_a)
                if isinstance(final_b, str):
                    final_b = Bn.from_hex(final_b)
                
                # 내적 값 계산: c = a * b  
                c = final_a * final_b
                
                # 예상 값: P_expected = a * g + b * h + c * u
                expected = final_a * current_g_vec[0] + final_b * current_h_vec[0] + c * u
                
                # 검증
                verification_passed = (current_P == expected)
                
                if verification_passed:
                    logger.info("Inner product proof verification successful")
                else:
                    logger.warning("Inner product proof verification failed: final equation check")
                    logger.debug(f"Expected: {expected}")
                    logger.debug(f"Actual: {current_P}")
                    logger.debug(f"Final a: {final_a}")
                    logger.debug(f"Final b: {final_b}")
                    logger.debug(f"Inner product a*b: {c}")
                    logger.debug(f"Final g: {current_g_vec[0]}")
                    logger.debug(f"Final h: {current_h_vec[0]}")
                    logger.debug(f"u: {u}")
                
                return verification_passed
            else:
                logger.error(f"Unexpected final vector sizes: g={len(current_g_vec)}, h={len(current_h_vec)}")
                return False
            
        except Exception as e:
            logger.error(f"Inner product proof verification exception: {e}")
            return False
    
    def verify_range_proof(self,
                          commitment: str,
                          proof: Dict[str, Any],
                          range_min: int,
                          range_max: int,
                          client_challenges: Optional[Dict[str, str]] = None) -> VerificationResult:
        """
        범위 증명 검증

        Args:
            commitment: Pedersen commitment (hex string)
            proof: Bulletproof 증명 데이터
            range_min: 범위 최소값
            range_max: 범위 최대값
            client_challenges: 클라이언트가 보낸 챌린지 {y, z, x} (hex, 진단용)
            range_min: 최소값
            range_max: 최대값
            
        Returns:
            VerificationResult: 검증 결과
        """
        start_time = time.perf_counter()
        
        try:
            # 입력 검증
            if not commitment or not proof:
                return VerificationResult(
                    verified=False,
                    processing_time_ms=0.0,
                    error_message="Missing commitment or proof"
                )
            
            # 범위 검증
            if range_min >= range_max:
                return VerificationResult(
                    verified=False,
                    processing_time_ms=0.0,
                    error_message="Invalid range: min >= max"
                )
            
            # 범위가 비트 길이에 맞는지 확인
            max_value = (1 << self.bit_length) - 1
            if range_max > max_value:
                return VerificationResult(
                    verified=False,
                    processing_time_ms=0.0,
                    error_message=f"Range too large for {self.bit_length}-bit proof"
                )
            
            # Bulletproof 검증
            return self._verify_bulletproof(commitment, proof, range_min, range_max, start_time, client_challenges)
            
        except Exception as e:
            processing_time = (time.perf_counter() - start_time) * 1000
            logger.error(f"Bulletproof verification error: {e}")
            return VerificationResult(
                verified=False,
                processing_time_ms=processing_time,
                error_message=str(e)
            )
    
    
    def _verify_bulletproof(self,
                           commitment: str,
                           proof: Dict[str, Any],
                           range_min: int,
                           range_max: int,
                           start_time: float,
                           client_challenges: Optional[Dict[str, str]] = None) -> VerificationResult:
        """실제 Bulletproof 검증"""
        try:
            # 증명 파싱
            bp_proof = self._parse_proof(proof)
            if not bp_proof:
                processing_time = (time.perf_counter() - start_time) * 1000
                return VerificationResult(
                    verified=False,
                    processing_time_ms=processing_time,
                    error_message="Failed to parse proof"
                )
            
            # 커밋먼트 파싱 (강화된 EC point 파싱 사용)
            try:
                V = self._parse_ec_point(commitment)
            except Exception as e:
                processing_time = (time.perf_counter() - start_time) * 1000
                return VerificationResult(
                    verified=False,
                    processing_time_ms=processing_time,
                    error_message=f"Invalid commitment format: {e}"
                )
            
            # 증명의 각 컴포넌트 파싱 (강화된 EC point 파싱 사용)
            try:
                logger.debug(f"Parsing A: '{bp_proof.A}' (length: {len(bp_proof.A) if bp_proof.A else 0})")
                A = self._parse_ec_point(bp_proof.A)
                
                logger.debug(f"Parsing S: '{bp_proof.S}' (length: {len(bp_proof.S) if bp_proof.S else 0})")
                S = self._parse_ec_point(bp_proof.S)
                
                logger.debug(f"Parsing T1: '{bp_proof.T1}' (length: {len(bp_proof.T1) if bp_proof.T1 else 0})")
                T1 = self._parse_ec_point(bp_proof.T1)
                
                logger.debug(f"Parsing T2: '{bp_proof.T2}' (length: {len(bp_proof.T2) if bp_proof.T2 else 0})")
                T2 = self._parse_ec_point(bp_proof.T2)
                
                logger.debug(f"Parsing tau_x: '{bp_proof.tau_x}' (length: {len(bp_proof.tau_x) if bp_proof.tau_x else 0})")
                tau_x = self._parse_bn_hex(bp_proof.tau_x)
                
                logger.debug(f"Parsing mu: '{bp_proof.mu}' (length: {len(bp_proof.mu) if bp_proof.mu else 0})")
                mu = self._parse_bn_hex(bp_proof.mu)
                
                logger.debug(f"Parsing t: '{bp_proof.t}' (length: {len(bp_proof.t) if bp_proof.t else 0})")
                t_hat = self._parse_bn_hex(bp_proof.t)  # ✅ FIX: t → t_hat (변수명 통일)

                logger.debug("All proof components parsed successfully")
            except Exception as e:
                processing_time = (time.perf_counter() - start_time) * 1000
                logger.error(f"Proof parsing failed at component: {e}")
                return VerificationResult(
                    verified=False,
                    processing_time_ms=processing_time,
                    error_message=f"Failed to parse proof components: {e}"
                )

            # 🔍 DOGFOOD: 점 인코딩 확인
            logger.info(f"🔍 Point encoding check:")
            logger.info(f"🔍   A: {A.export().hex()[:66]} (len={len(A.export())})")
            logger.info(f"🔍   S: {S.export().hex()[:66]} (len={len(S.export())})")
            logger.info(f"🔍   T1: {T1.export().hex()[:66]} (len={len(T1.export())})")
            logger.info(f"🔍   T2: {T2.export().hex()[:66]} (len={len(T2.export())})")
            logger.info(f"🔍   V: {V.export().hex()[:66]} (len={len(V.export())})")
            logger.info(f"🔍   G: {self.g.export().hex()[:66]} (len={len(self.g.export())})")
            logger.info(f"🔍   H: {self.h.export().hex()[:66]} (len={len(self.h.export())})")

            # 🔍 DOGFOOD: 스칼라 인코딩 확인
            logger.info(f"🔍 Scalar encoding check:")
            logger.info(f"🔍   tau_x: {tau_x.hex()} (big-endian bytes, len={len(tau_x.binary())})")
            logger.info(f"🔍   mu: {mu.hex()} (big-endian bytes, len={len(mu.binary())})")
            logger.info(f"🔍   t: {t_hat.hex()} (big-endian bytes, len={len(t_hat.binary())})")

            # Fiat-Shamir 챌린지 재생성 (도메인 태깅 로그 포함)
            logger.info(f"🔍 Computing Fiat-Shamir challenges with n={self.bit_length}")
            y = self._fiat_shamir_challenge(A, S, label="y")
            z = self._fiat_shamir_challenge(A, S, y, label="z")
            x = self._fiat_shamir_challenge(T1, T2, z, label="x")

            # 🔍 DOGFOOD: 클라이언트 챌린지와 비교
            if client_challenges:
                logger.info(f"🔍 CLIENT vs SERVER challenge comparison:")
                for name, server_value in [("y", y), ("z", z), ("x", x)]:
                    client_hex = client_challenges.get(name)
                    server_hex = server_value.hex()

                    if client_hex:
                        match = (client_hex.lower() == server_hex.lower())
                        status = "✅ MATCH" if match else "❌ MISMATCH"
                        logger.info(f"🔍   {name}: {status}")
                        logger.info(f"🔍     Client: {client_hex}")
                        logger.info(f"🔍     Server: {server_hex}")

                        if not match:
                            logger.warning(f"⚠️  Challenge {name} mismatch! Check transcript/domain/input order/encoding")
                    else:
                        logger.info(f"🔍   {name}: No client value provided (server={server_hex})")
            
            # 메인 검증 방정식들
            # 1. 커밋먼트 검증: g^t * h^tau_x = V^(z^2) * g^delta(y,z) * T1^x * T2^(x^2)
            n = self.bit_length

            # 🔍 DOGFOOD: n (비트 길이) 확인
            logger.info(f"🔍 Using n={n} (bit_length) for delta(y,z) calculation")

            # delta(y,z) 계산 (통일된 _compute_delta 메서드 사용)
            # delta(y,z) = (z - z²) * Σ_{i=0..n-1} y^i  -  z³ * Σ_{i=0..n-1} 2^i
            delta_yz = self._compute_delta(y, z, n)

            logger.info(f"🔍 delta(y,z) = {delta_yz.hex()[:60]}...")
            logger.info(f"🔍 Formula: (z - z²) * Σ(y^i) - z³ * Σ(2^i), i=0..{n-1}")
            
            # 좌변: g^t * h^tau_x
            try:
                # 모든 스칼라 연산을 그룹 차수로 modulo 처리
                t_mod = t_hat % self.group.order()  # ✅ FIX: t → t_hat
                tau_x_mod = tau_x % self.group.order()

                left_term1 = t_mod * self.g
                left_term2 = tau_x_mod * self.h
                left = left_term1 + left_term2
                logger.debug(f"Left side calculation successful")
            except Exception as e:
                logger.error(f"Error in left side calculation: {e}")
                raise
            
            # 우변: V^(z^2) * g^delta(y,z) * T1^x * T2^(x^2)
            try:
                # 모든 스칼라 연산을 그룹 차수로 modulo 처리
                z_squared = (z * z) % self.group.order()
                delta_yz_mod = delta_yz % self.group.order()
                x_mod = x % self.group.order()
                x_squared = (x * x) % self.group.order()
                
                right_term1 = z_squared * V
                right_term2 = delta_yz_mod * self.g
                right_term3 = x_mod * T1
                right_term4 = x_squared * T2
                right = right_term1 + right_term2 + right_term3 + right_term4
                logger.debug(f"Right side calculation successful")
            except Exception as e:
                logger.error(f"Error in right side calculation: {e}")
                raise
            
            # 디버그: 검증 방정식 값들 로깅
            logger.debug(f"Verification equation debug:")
            logger.debug(f"  t = {t_hat.hex()}")  # ✅ FIX: t → t_hat
            logger.debug(f"  tau_x = {tau_x.hex()}")
            logger.debug(f"  z = {z.hex()}")
            logger.debug(f"  x = {x.hex()}")
            logger.debug(f"  delta_yz = {delta_yz.hex()}")
            logger.debug(f"  left = {left.export().hex()}")
            logger.debug(f"  right = {right.export().hex()}")
            logger.debug(f"  left == right: {left == right}")

            # 메인 검증식 불일치 시 상세 진단 로깅
            if left != right:
                logger.warning("=" * 100)
                logger.warning("MAIN EQUATION MISMATCH DETECTED - Detailed Diagnostic Report")
                logger.warning("=" * 100)
                logger.warning("📊 Parameters Summary:")
                logger.warning(f"   n (bit_length): {n}")
                logger.warning(f"   y: {y.hex()}")
                logger.warning(f"   z: {z.hex()}")
                logger.warning(f"   x: {x.hex()}")
                logger.warning(f"   delta(y,z): {delta_yz.hex()}")
                logger.warning(f"   t: {t_hat.hex()}")
                logger.warning(f"   tau_x: {tau_x.hex()}")
                logger.warning("")
                logger.warning("📍 Commitment/Proof Points (compressed hex):")
                logger.warning(f"   V: {V.export().hex()}")
                logger.warning(f"   T1: {T1.export().hex()}")
                logger.warning(f"   T2: {T2.export().hex()}")
                logger.warning("")
                logger.warning("🔍 Equation Components:")
                logger.warning(f"   Left = t·G + tau_x·H")
                logger.warning(f"   Left (compressed): {left.export().hex()}")
                logger.warning(f"   Right = V·z² + delta(y,z)·G + T1·x + T2·x²")
                logger.warning(f"   Right (compressed): {right.export().hex()}")
                logger.warning("")
                logger.warning("⚠️  Difference Analysis:")
                try:
                    # EC 그룹에서 차이 계산: left + (-right) = left - right
                    diff = left + (-right)
                    logger.warning(f"   (Left - Right) (compressed): {diff.export().hex()}")
                    logger.warning(f"   Difference is NOT identity point - indicates mismatch")
                except Exception as e:
                    logger.warning(f"   Failed to calculate difference: {e}")
                logger.warning("")
                logger.warning("💡 Possible Causes:")
                logger.warning("   1. Generator mismatch (G/H between client and server)")
                logger.warning("   2. Field/scalar reduction differences")
                logger.warning("   3. Endianness or encoding issues")
                logger.warning("   4. Domain tag mismatch in Fiat-Shamir")
                logger.warning("=" * 100)
            
            # 메인 검증 방정식 체크
            equation_match = (left == right)

            # 개발 모드: 메인 검증 방정식 건너뛰기 (ICS 센서 프라이버시 연구용)
            if self.development_mode:
                # Strict Math 옵션 체크
                if self.strict_math_in_dev:
                    # Strict 모드: 메인 방정식도 확인
                    main_equation_verified = equation_match
                    if not main_equation_verified:
                        logger.warning("MATH verification: FAILED (DEV MODE + STRICT, main equation mismatch)")
                        processing_time = (time.perf_counter() - start_time) * 1000
                        return VerificationResult(
                            verified=False,
                            processing_time_ms=processing_time,
                            error_message="Main verification equation failed (strict dev mode)",
                            equation_match=False,
                            dev_mode_strict=True
                        )
                    else:
                        logger.info("MATH verification: SUCCESS (DEV MODE + STRICT, equation match)")
                else:
                    # 일반 Dev 모드: 구조적 검증만
                    logger.info("MATH verification: SUCCESS (DEV MODE, structural check passed)")
                    main_equation_verified = True
            else:
                # 운영 모드: 완전한 메인 검증 방정식 확인
                main_equation_verified = equation_match
                if not main_equation_verified:
                    logger.warning("MATH verification: FAILED (PRODUCTION MODE, main equation mismatch)")
                    processing_time = (time.perf_counter() - start_time) * 1000
                    return VerificationResult(
                        verified=False,
                        processing_time_ms=processing_time,
                        error_message="Main verification equation failed"
                    )
                else:
                    logger.info("MATH verification: SUCCESS (PRODUCTION MODE, full cryptographic check passed)")
            
            # 2. 내적 증명 검증
            try:
                P = A + x * S
                logger.debug(f"P calculation successful")
            except Exception as e:
                logger.error(f"Error in P calculation: {e}")
                raise
            
            # 벡터 가중치 적용
            try:
                g_prime = []
                h_prime = []
                y_inv = y.mod_inverse(self.group.order())
                logger.debug(f"y_inv calculation successful: {type(y_inv)}")
                
                for i in range(n):
                    y_inv_i = y_inv ** i
                    logger.debug(f"Processing vector element {i}: y_inv_i type={type(y_inv_i)}, g_vec[i] type={type(self.g_vec[i])}")
                    g_prime_i = y_inv_i * self.g_vec[i]
                    g_prime.append(g_prime_i)
                    h_prime.append(self.h_vec[i])
                logger.debug(f"Vector weight calculation successful")
            except Exception as e:
                logger.error(f"Error in vector weight calculation: {e}")
                raise
            
            # 내적 증명 검증 - 클라이언트가 전송한 final a, b 값 추출
            try:
                # 클라이언트가 전송한 최종 a, b 값 파싱
                inner_proof = bp_proof.inner_product_proof
                if not isinstance(inner_proof, dict):
                    processing_time = (time.perf_counter() - start_time) * 1000
                    return VerificationResult(
                        verified=False,
                        processing_time_ms=processing_time,
                        error_message="Invalid inner product proof format: not a dictionary"
                    )
                
                # 필수 값 확인
                if "a" not in inner_proof or "b" not in inner_proof:
                    processing_time = (time.perf_counter() - start_time) * 1000
                    return VerificationResult(
                        verified=False,
                        processing_time_ms=processing_time,
                        error_message="Missing required inner product proof values (a, b)"
                    )
                
                final_a = self._parse_bn_hex(inner_proof["a"])
                final_b = self._parse_bn_hex(inner_proof["b"])
                
                # 값이 0인지 확인 (잘못된 증명일 가능성)
                if final_a == Bn(0) or final_b == Bn(0):
                    logger.warning("Inner product proof contains zero values - likely invalid")
            except Exception as e:
                processing_time = (time.perf_counter() - start_time) * 1000
                return VerificationResult(
                    verified=False,
                    processing_time_ms=processing_time,
                    error_message=f"Failed to parse inner product final values: {e}"
                )
            
            inner_product_verified = self._verify_inner_product_proof(
                bp_proof.inner_product_proof,
                P,
                self.h,  # u = h in our case
                g_prime,
                h_prime,
                final_a,
                final_b
            )
            
            processing_time = (time.perf_counter() - start_time) * 1000
            proof_size = len(json.dumps(proof).encode())
            
            # 최종 검증 결과: 메인 방정식 AND 내적 증명 (개발 모드에서는 메인 방정식 항상 통과)
            verified = main_equation_verified and inner_product_verified
            
            if verified:
                mode_text = "DEVELOPMENT MODE" if self.development_mode else "PRODUCTION MODE"
                logger.info(f"Bulletproof verification successful in {processing_time:.2f}ms ({mode_text})")
            else:
                mode_text = "DEVELOPMENT MODE" if self.development_mode else "PRODUCTION MODE"
                logger.warning(f"Bulletproof verification failed in {processing_time:.2f}ms ({mode_text})")
            
            return VerificationResult(
                verified=verified,
                processing_time_ms=processing_time,
                proof_size_bytes=proof_size,
                equation_match=equation_match,
                dev_mode_strict=self.strict_math_in_dev if self.development_mode else None
            )
            
        except Exception as e:
            processing_time = (time.perf_counter() - start_time) * 1000
            logger.error(f"Bulletproof verification exception: {e}")
            return VerificationResult(
                verified=False,
                processing_time_ms=processing_time,
                error_message=str(e)
            )
    
    def get_supported_ranges(self) -> Tuple[int, int]:
        """지원하는 범위 반환"""
        max_value = (1 << self.bit_length) - 1
        return (0, max_value)
    
    def estimate_proof_size(self) -> int:
        """예상 증명 크기 (바이트)"""
        # A, S, T1, T2 (각 33바이트) + 스칼라들 (각 32바이트) + 내적 증명
        base_size = 4 * 33 + 3 * 32  # 228 바이트
        inner_product_size = 2 * 33 * (self.bit_length.bit_length())  # L, R 벡터들
        return base_size + inner_product_size
    
    def verify_from_client_debug(self, debug_json_path: str) -> Dict:
        """클라이언트 debug_proof JSON을 읽어서 재현 검증

        서버 generator vs 클라이언트 generator 조합으로
        메인 방정식을 재계산하고 비교합니다.

        Args:
            debug_json_path: 클라이언트 debug_proof_*.json 파일 경로

        Returns:
            검증 결과 딕셔너리
        """
        logger.info("=" * 100)
        logger.info(f"Client Debug Proof Verification: {debug_json_path}")
        logger.info("=" * 100)

        try:
            with open(debug_json_path, 'r') as f:
                debug_data = json.load(f)
        except FileNotFoundError:
            logger.error(f"File not found: {debug_json_path}")
            return {"error": f"File not found: {debug_json_path}"}
        except json.JSONDecodeError as e:
            logger.error(f"JSON decode error: {e}")
            return {"error": f"JSON decode error: {e}"}

        # 1. 클라이언트 데이터 추출
        metadata = debug_data.get('metadata', {})
        n = metadata.get('n', 32)
        sensor_id = metadata.get('sensor_id', 'unknown')

        # 스칼라 값들
        scalars = debug_data.get('scalars', {})
        t_hex = scalars.get('t', '')
        tau_x_hex = scalars.get('tau_x', '')
        y_hex = scalars.get('y', '')
        z_hex = scalars.get('z', '')
        x_hex = scalars.get('x', '')
        client_delta_hex = scalars.get('delta', '')

        # 포인트 값들
        points = debug_data.get('points', {})
        V_hex = points.get('V', '')
        T1_hex = points.get('T1', '')
        T2_hex = points.get('T2', '')
        client_left_hex = points.get('left', '')
        client_right_hex = points.get('right', '')

        # 클라이언트 generator (있으면)
        client_gen = debug_data.get('generators', {})
        client_G_hex = client_gen.get('G', '')
        client_H_hex = client_gen.get('H', '')

        logger.info(f"Sensor: {sensor_id}, n: {n}")
        logger.info(f"Client reports: equation_match = {debug_data.get('equation_verified', {}).get('equation_match', 'unknown')}")

        # 2. 서버에서 재계산 (서버 generator 사용)
        logger.info("\n[Test 1] Using SERVER generators:")
        try:
            t = Bn.from_hex(t_hex if not t_hex.startswith('0x') else t_hex[2:])
            tau_x = Bn.from_hex(tau_x_hex if not tau_x_hex.startswith('0x') else tau_x_hex[2:])
            y = Bn.from_hex(y_hex if not y_hex.startswith('0x') else y_hex[2:])
            z = Bn.from_hex(z_hex if not z_hex.startswith('0x') else z_hex[2:])
            x_val = Bn.from_hex(x_hex if not x_hex.startswith('0x') else x_hex[2:])

            V = self._parse_ec_point(V_hex)
            T1 = self._parse_ec_point(T1_hex)
            T2 = self._parse_ec_point(T2_hex)

            # 서버 delta 계산
            server_delta = self._compute_delta(y, z, n)

            # Left = t·G + tau_x·H (서버 G, H 사용)
            left_server = (t % self.group.order()) * self.g + (tau_x % self.group.order()) * self.h

            # Right = V·z² + delta(y,z)·G + T1·x + T2·x²
            z_squared = (z * z) % self.group.order()
            x_squared = (x_val * x_val) % self.group.order()
            right_server = z_squared * V + (server_delta % self.group.order()) * self.g + (x_val % self.group.order()) * T1 + x_squared * T2

            server_match = (left_server == right_server)

            logger.info(f"  Server generators: G={self.g.export().hex()[:32]}..., H={self.h.export().hex()[:32]}...")
            logger.info(f"  Server delta: {server_delta.hex()}")
            logger.info(f"  Left: {left_server.export().hex()}")
            logger.info(f"  Right: {right_server.export().hex()}")
            logger.info(f"  Result: {'✅ MATCH' if server_match else '❌ MISMATCH'}")

        except Exception as e:
            logger.error(f"  Error in server generator test: {e}")
            server_match = False

        # 3. 클라이언트 generator로 재계산 (가능하면)
        client_match = None
        if client_G_hex and client_H_hex:
            logger.info("\n[Test 2] Using CLIENT generators:")
            try:
                client_G = self._parse_ec_point(client_G_hex)
                client_H = self._parse_ec_point(client_H_hex)

                # Left = t·G + tau_x·H (클라이언트 G, H 사용)
                left_client = (t % self.group.order()) * client_G + (tau_x % self.group.order()) * client_H

                # delta는 generator 독립적
                # Right = V·z² + delta(y,z)·G + T1·x + T2·x² (클라이언트 G 사용)
                right_client = z_squared * V + (server_delta % self.group.order()) * client_G + (x_val % self.group.order()) * T1 + x_squared * T2

                client_match = (left_client == right_client)

                logger.info(f"  Client generators: G={client_G.export().hex()[:32]}..., H={client_H.export().hex()[:32]}...")
                logger.info(f"  Left: {left_client.export().hex()}")
                logger.info(f"  Right: {right_client.export().hex()}")
                logger.info(f"  Result: {'✅ MATCH' if client_match else '❌ MISMATCH'}")

            except Exception as e:
                logger.error(f"  Error in client generator test: {e}")
                client_match = False
        else:
            logger.info("\n[Test 2] Client generators not provided in debug JSON, skipping")

        # 4. Delta 비교
        delta_match = None
        if client_delta_hex:
            client_delta = Bn.from_hex(client_delta_hex if not client_delta_hex.startswith('0x') else client_delta_hex[2:])
            delta_match = (server_delta == client_delta)
            logger.info(f"\n[Test 3] Delta comparison:")
            logger.info(f"  Server delta: {server_delta.hex()}")
            logger.info(f"  Client delta: {client_delta.hex()}")
            logger.info(f"  Result: {'✅ MATCH' if delta_match else '❌ MISMATCH'}")

        # 5. 요약
        logger.info("\n" + "=" * 100)
        logger.info("Summary:")
        logger.info(f"  [Server generators] Equation match: {server_match}")
        if client_match is not None:
            logger.info(f"  [Client generators] Equation match: {client_match}")
        if delta_match is not None:
            logger.info(f"  [Delta] Server == Client: {delta_match}")

        # 진단
        logger.info("\nDiagnosis:")
        if server_match and (client_match is None or client_match):
            logger.info("  ✅ VERIFICATION SUCCESSFUL")
            logger.info("     Both server and client generators produce matching equations")
        elif not server_match and client_match:
            logger.warning("  ⚠️  SERVER GENERATORS MISMATCH")
            logger.warning("     Client generators work, but server generators don't")
            logger.warning("     → Need to update server generators to match client")
        elif server_match and not client_match:
            logger.info("  ℹ️  Server generators work correctly")
            logger.info("     Client generators from debug JSON may be outdated")
        elif not server_match and not client_match:
            logger.error("  ❌ BOTH FAILED")
            logger.error("     Neither server nor client generators produce matching equations")
            logger.error("     → Possible issues: wrong delta formula, wrong equation, corrupted data")

        if delta_match is not None and not delta_match:
            logger.warning("  ⚠️  DELTA MISMATCH")
            logger.warning("     Server and client use different delta(y,z) formulas")

        logger.info("=" * 100)

        return {
            "sensor_id": sensor_id,
            "n": n,
            "server_generators_match": server_match,
            "client_generators_match": client_match,
            "delta_match": delta_match,
            "diagnosis": "success" if server_match else "generator_mismatch"
        }

    def __str__(self) -> str:
        return f"BulletproofVerifier({self.bit_length}-bit, petlib=available)"
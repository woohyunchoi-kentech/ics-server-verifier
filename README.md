# ICS Server Verifier

> Cryptographic Verification Server for Industrial Control Systems (ICS)

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.104+-green.svg)](https://fastapi.tiangolo.com/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## 🎯 Overview

ICS Server Verifier is a production-ready cryptographic verification server designed for Industrial Control Systems. It provides secure verification of sensor data integrity while preserving privacy through multiple cryptographic schemes.

### Supported Algorithms

| Algorithm | Purpose | Performance |
|-----------|---------|-------------|
| **Bulletproof** | Zero-Knowledge Range Proofs | ~15-20ms |
| **HMAC** | Message Authentication | <1ms |
| **Ed25519** | Digital Signatures | ~2-3ms |
| **CKKS** | Homomorphic Encryption | ~50-100ms |

## 🏗️ Architecture

```
┌─────────────┐
│   Sensors   │ (ICS Devices)
└──────┬──────┘
       │ HTTP/HTTPS
       ↓
┌─────────────────────────────────────┐
│     ICS Server Verifier             │
│  ┌───────────────────────────────┐  │
│  │  API Layer (FastAPI)          │  │
│  │  • Bulletproof Verification   │  │
│  │  • HMAC Verification          │  │
│  │  • Ed25519 Verification       │  │
│  │  • CKKS Decryption            │  │
│  └───────────────────────────────┘  │
│  ┌───────────────────────────────┐  │
│  │  Crypto Layer                 │  │
│  │  • Nonce Replay Prevention    │  │
│  │  • Audit Logging              │  │
│  │  • Metrics Tracking           │  │
│  └───────────────────────────────┘  │
│  ┌───────────────────────────────┐  │
│  │  Storage Layer                │  │
│  │  • Sensor Data Storage        │  │
│  │  • Reveal Storage (Optional)  │  │
│  └───────────────────────────────┘  │
└─────────────────────────────────────┘
```

## 🚀 Quick Start

### Prerequisites

- Python 3.10 or higher
- pip package manager
- Virtual environment (recommended)

### Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/ics-server-verifier.git
cd ics-server-verifier

# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate  # On Linux/Mac
# or
.venv\Scripts\activate  # On Windows

# Install dependencies
pip install -r requirements.txt

# Create configuration file
cp .env.example .env
nano .env  # Edit configuration
```

### Configuration

Create a `.env` file with the following variables:

```bash
# Server Configuration
SERVER_HOST=0.0.0.0
SERVER_PORT=8085

# Bulletproof Settings
BULLETPROOF_DEV_MODE=false
VERIFY_MATH=true

# Security
HMAC_SECRET_KEY=your-256-bit-secret-key-here

# Optional: Reveal Server
REVEAL_SERVER_HOST=192.168.0.9
REVEAL_SERVER_PORT=9000
```

### Run Server

```bash
# Development mode
python main.py --reload --log-level DEBUG

# Production mode
python main.py --host 0.0.0.0 --port 8085

# Check dependencies
python main.py --check-deps
```

Server will start on `http://0.0.0.0:8085`

API Documentation available at:
- **Swagger UI**: `http://localhost:8085/docs`
- **ReDoc**: `http://localhost:8085/redoc`

## 📡 API Endpoints

### Bulletproof Verification

Verify zero-knowledge range proofs without revealing the actual value.

```http
POST /api/v1/verify/bulletproof
Content-Type: application/json

{
  "sensor": "SENSOR-001",
  "nonce": "unique-nonce-12345",
  "commitment": "04a1b2c3...",
  "proof": {
    "A": "04...",
    "S": "04...",
    "T_1": "04...",
    "T_2": "04...",
    "tau_x": "...",
    "mu": "...",
    "t_hat": "...",
    "inner_product_proof": {
      "L": [...],
      "R": [...],
      "a": "...",
      "b": "..."
    }
  },
  "range_min": 0,
  "range_max": 100
}
```

**Response:**
```json
{
  "verified": true,
  "sensor_id": "SENSOR-001",
  "nonce": "unique-nonce-12345",
  "verification_time_ms": 15.2
}
```

### HMAC Verification

Verify message authentication codes.

```http
POST /api/v1/verify/hmac
Content-Type: application/json

{
  "sensor": "SENSOR-001",
  "nonce": "unique-nonce-12345",
  "value": 42.5,
  "timestamp": 1700000000,
  "hmac": "a1b2c3d4e5f6..."
}
```

### Ed25519 Verification

Verify digital signatures.

```http
POST /api/v1/verify/ed25519
Content-Type: application/json

{
  "sensor": "SENSOR-001",
  "nonce": "unique-nonce-12345",
  "value": 42.5,
  "timestamp": 1700000000,
  "signature": "a1b2c3...",
  "public_key": "e5f6g7..."
}
```

### Health Check

```http
GET /health

Response:
{
  "status": "healthy",
  "timestamp": 1700000000,
  "version": "1.0.0",
  "uptime_seconds": 3600,
  "verifiers": {
    "bulletproof": "available",
    "hmac": "available",
    "ed25519": "available",
    "ckks": "available"
  }
}
```

### Metrics

```http
GET /api/v1/metrics/summary

Response:
{
  "summary": {
    "total_requests": 1000,
    "count_by_mode": {"bulletproof": 600, "hmac": 400},
    "count_by_result": {"ok": 950, "fail": 50},
    "avg_latency_ms": 15.5,
    "min_latency_ms": 0.5,
    "max_latency_ms": 50.2
  },
  "last_events": [...]
}
```

## 🔒 Security Features

### Nonce Replay Prevention
- **TTL-based Cache**: 5-minute time-to-live for nonces
- **Thread-safe**: Concurrent request handling
- **Automatic Cleanup**: Expired nonces removed automatically

### Audit Logging
- **Comprehensive**: All verification attempts logged
- **Structured**: JSON-formatted audit trails
- **Rotation**: 10MB rotation, 7-day retention

### Authentication
- **API Key**: Header-based authentication (`X-API-Key`)
- **Rate Limiting**: Configurable per endpoint
- **Input Validation**: Strict schema validation with Pydantic

## 📊 Performance

### Benchmarks

| Operation | Avg Latency | Throughput |
|-----------|-------------|------------|
| Bulletproof Verification | 15-20ms | ~50 req/s |
| HMAC Verification | <1ms | ~1000 req/s |
| Ed25519 Verification | 2-3ms | ~300 req/s |
| CKKS Decryption | 50-100ms | ~10 req/s |

### Scalability
- **Concurrent Processing**: AsyncIO with FastAPI
- **100+ Sensors**: Designed for high-volume networks
- **Thread Pools**: CPU-intensive operations isolated

## 🛠️ Development

### Project Structure

```
ics-server-verifier/
├── main.py                     # Entry point
├── api/                        # API layer
│   ├── app.py                  # FastAPI app
│   ├── endpoints.py            # Verification endpoints
│   ├── bulletproof_endpoint.py # Bulletproof specific
│   └── utils/                  # Utilities
├── crypto/                     # Cryptography
│   ├── bulletproof_verifier.py
│   ├── hmac_verifier.py
│   ├── ed25519_verifier.py
│   └── ckks_verifier.py
├── storage/                    # Data storage
├── config/                     # Configuration
└── monitoring/                 # Performance monitoring
```

### Code Quality

- **Type Hints**: Full Python type annotations
- **Docstrings**: Comprehensive documentation
- **Modular**: Clear separation of concerns

## 📝 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 👥 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## 🙏 Acknowledgments

- **Bulletproofs**: Based on the paper by Bünz et al. ([eprint.iacr.org/2017/1066](https://eprint.iacr.org/2017/1066))
- **CKKS**: Homomorphic encryption scheme by Cheon et al.
- **FastAPI**: Modern web framework by Sebastián Ramírez
- **petlib**: Elliptic curve cryptography library

## 📧 Support

For questions and support, please open an issue on GitHub.

---

**⚠️ Production Notice**: This is a cryptographic verification server. Ensure proper security configuration (HTTPS, strong keys, firewall rules) before deploying to production environments.

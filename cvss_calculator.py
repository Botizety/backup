#!/usr/bin/env python3
"""
CVSS Calculator Module for AUVAP
=================================

Provides dynamic CVSS computation, validation, and enrichment using:
1. NVD (National Vulnerability Database) API v2.0
2. Mathematical CVSS v3.1 computation
3. LLM-based estimation for missing data
4. SQLite-based caching for performance

Usage:
    from cvss_calculator import compute_cvss, enrich_finding_with_cvss

    result = compute_cvss(
        cve="CVE-2020-1938",
        description="Tomcat AJP file read",
        existing_score=9.8
    )

Author: AUVAP Team
License: Educational Use Only
"""

import os
import sys
import time
import json
import sqlite3
import logging
from typing import Optional, Dict, Any
from datetime import datetime, timedelta
from pathlib import Path
from dataclasses import dataclass, asdict

try:
    import requests
except ImportError:
    print("WARNING: requests library not installed. NVD API will not be available.")
    print("Install with: pip install requests")
    requests = None

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


# Configuration
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_DB_PATH = Path("cache/cvss_cache.db")
CACHE_EXPIRY_DAYS = 30
RATE_LIMIT_DELAY = 6.0

# CVSS v3.1 metric value mappings (unified structure)
CVSS_METRIC_VALUES = {
    'AV': {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.2},
    'AC': {'L': 0.77, 'H': 0.44},
    'PR': {
        'U': {'N': 0.85, 'L': 0.62, 'H': 0.27},
        'C': {'N': 0.85, 'L': 0.68, 'H': 0.50}
    },
    'UI': {'N': 0.85, 'R': 0.62},
    'IMPACT': {'N': 0.0, 'L': 0.22, 'H': 0.56}
}

# Severity thresholds
SEVERITY_RANGES = [(0.0, "None"), (4.0, "Low"), (7.0, "Medium"), (9.0, "High"), (10.1, "Critical")]


@dataclass
class CVSSMetrics:
    """CVSS v3.1 Base Metrics"""
    attack_vector: str  # N/A/L/P
    attack_complexity: str  # L/H
    privileges_required: str  # N/L/H
    user_interaction: str  # N/R
    scope: str  # U/C
    confidentiality: str  # N/L/H
    integrity: str  # N/L/H
    availability: str  # N/L/H

    def to_vector_string(self) -> str:
        """Convert metrics to CVSS vector string"""
        return (
            f"CVSS:3.1/AV:{self.attack_vector}/AC:{self.attack_complexity}/"
            f"PR:{self.privileges_required}/UI:{self.user_interaction}/S:{self.scope}/"
            f"C:{self.confidentiality}/I:{self.integrity}/A:{self.availability}"
        )


@dataclass
class CVSSResult:
    """Complete CVSS computation result"""
    cvss_score: float
    cvss_vector: str
    severity: str
    confidence: str
    source: str
    validated: bool
    metrics: Optional[CVSSMetrics] = None
    timestamp: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        result = asdict(self)
        if self.metrics:
            result['metrics'] = asdict(self.metrics)
        return result


class CVSSCalculator:
    """Main CVSS calculation and validation engine"""

    def __init__(self, api_key: Optional[str] = None, llm_provider: str = "auto"):
        """Initialize CVSS Calculator with optional NVD API key and LLM provider"""
        self.api_key = api_key or os.environ.get("NVD_API_KEY")
        self.llm_provider = llm_provider
        self.last_api_call = 0
        self._init_cache()
        logger.info(f"CVSSCalculator initialized (API key: {'Yes' if self.api_key else 'No'})")

    def _init_cache(self):
        """Initialize SQLite cache database"""
        try:
            CACHE_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
            with sqlite3.connect(str(CACHE_DB_PATH)) as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS cvss_cache (
                        cve TEXT PRIMARY KEY,
                        cvss_data TEXT NOT NULL,
                        fetched_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
            logger.info(f"Cache initialized at {CACHE_DB_PATH}")
        except Exception as e:
            logger.error(f"Failed to initialize cache: {e}")

    def compute_cvss(
        self,
        cve: Optional[str] = None,
        description: str = "",
        existing_score: Optional[float] = None,
        force_refresh: bool = False
    ) -> CVSSResult:
        """
        Main entry point for CVSS computation with fallback priority:
        1. Cache → 2. NVD API → 3. LLM estimation → 4. Existing score → 5. Unavailable
        """
        logger.info(f"Computing CVSS for CVE={cve}, existing_score={existing_score}")

        # Priority 1: Cache
        if cve and not force_refresh:
            cached = self._cache_operation(cve, mode='read')
            if cached:
                logger.info(f"Cache hit for {cve}")
                return cached

        # Priority 2: NVD API
        if cve and requests:
            nvd_result = self._fetch_from_nvd(cve)
            if nvd_result:
                self._cache_operation(cve, mode='write', result=nvd_result)
                logger.info(f"NVD API success for {cve}: {nvd_result.cvss_score}")
                return nvd_result

        # Priority 3: LLM estimation
        if description and len(description) >= 20:
            llm_result = self._estimate_with_llm(description, cve)
            if llm_result and llm_result.cvss_score > 0:
                logger.info(f"LLM estimation for {cve or 'unknown'}: {llm_result.cvss_score}")
                return llm_result

        # Priority 4: Existing score fallback
        if existing_score:
            logger.info(f"Using existing score: {existing_score}")
            return CVSSResult(
                cvss_score=existing_score,
                cvss_vector="UNKNOWN",
                severity=_score_to_severity(existing_score),
                confidence="low",
                source="existing_score",
                validated=False,
                timestamp=datetime.now().isoformat()
            )

        # Priority 5: Unavailable
        logger.warning(f"Could not compute CVSS for {cve or 'unknown'}")
        return CVSSResult(
            cvss_score=0.0,
            cvss_vector="UNKNOWN",
            severity="None",
            confidence="none",
            source="unavailable",
            validated=False,
            timestamp=datetime.now().isoformat()
        )

    def validate_cvss(self, cve: str, reported_score: float) -> Dict[str, Any]:
        """Validate reported CVSS score against NVD"""
        logger.info(f"Validating {cve}: reported={reported_score}")
        result = self.compute_cvss(cve=cve, existing_score=reported_score)

        if result.source in ["nvd_api", "cached"]:
            discrepancy = abs(result.cvss_score - reported_score)
            is_accurate = discrepancy < 0.1
            validation = {
                "is_accurate": is_accurate,
                "official_score": result.cvss_score,
                "reported_score": reported_score,
                "discrepancy": round(discrepancy, 1),
                "official_vector": result.cvss_vector,
                "recommendation": "Accurate" if is_accurate else f"Update to official NVD score ({result.cvss_score})"
            }
        else:
            validation = {
                "is_accurate": None,
                "official_score": None,
                "reported_score": reported_score,
                "discrepancy": None,
                "recommendation": "Unable to validate - NVD data unavailable"
            }

        logger.info(f"Validation result: {validation['recommendation']}")
        return validation

    def _cache_operation(self, cve: str, mode: str = 'read', result: Optional[CVSSResult] = None) -> Optional[CVSSResult]:
        """Unified cache read/write operation"""
        try:
            with sqlite3.connect(str(CACHE_DB_PATH)) as conn:
                if mode == 'read':
                    cursor = conn.execute(
                        "SELECT cvss_data, fetched_at FROM cvss_cache WHERE cve = ?",
                        (cve,)
                    )
                    row = cursor.fetchone()
                    if not row:
                        return None

                    cvss_data, fetched_at = row
                    fetch_time = datetime.fromisoformat(fetched_at)

                    # Check expiry
                    if datetime.now() - fetch_time > timedelta(days=CACHE_EXPIRY_DAYS):
                        logger.info(f"Cache expired for {cve}")
                        return None

                    # Deserialize
                    data = json.loads(cvss_data)
                    data['source'] = 'cached'
                    if data.get('metrics'):
                        data['metrics'] = CVSSMetrics(**data['metrics'])
                    return CVSSResult(**data)

                elif mode == 'write' and result:
                    conn.execute(
                        "INSERT OR REPLACE INTO cvss_cache (cve, cvss_data, fetched_at) VALUES (?, ?, ?)",
                        (cve, json.dumps(result.to_dict()), datetime.now().isoformat())
                    )
                    logger.debug(f"Cached {cve}")
                    return None
        except Exception as e:
            logger.error(f"Cache {mode} error for {cve}: {e}")
            return None

    def _fetch_from_nvd(self, cve: str) -> Optional[CVSSResult]:
        """Fetch CVE data from NVD API with rate limiting"""
        if not requests:
            logger.warning("requests library not available")
            return None

        try:
            # Rate limiting
            elapsed = time.time() - self.last_api_call
            if elapsed < RATE_LIMIT_DELAY:
                time.sleep(RATE_LIMIT_DELAY - elapsed)

            # Build and send request
            headers = {'apiKey': self.api_key} if self.api_key else {}
            response = requests.get(f"{NVD_API_BASE}?cveId={cve}", headers=headers, timeout=10)
            self.last_api_call = time.time()

            if response.status_code != 200:
                logger.warning(f"NVD API returned {response.status_code} for {cve}")
                return None

            data = response.json()
            if 'vulnerabilities' not in data or not data['vulnerabilities']:
                logger.warning(f"No data found for {cve}")
                return None

            vuln = data['vulnerabilities'][0]['cve']

            # Extract CVSS v3.x (prefer v3.1)
            cvss_data = None
            if 'metrics' in vuln:
                for version in ['cvssMetricV31', 'cvssMetricV30']:
                    if version in vuln['metrics']:
                        cvss_data = vuln['metrics'][version][0]['cvssData']
                        break

            if not cvss_data:
                logger.warning(f"No CVSS v3.x data for {cve}")
                return None

            # Extract metrics with first-letter abbreviation
            metrics = CVSSMetrics(**{
                field: cvss_data.get(nvd_field, default)[0]
                for field, (nvd_field, default) in {
                    'attack_vector': ('attackVector', 'N'),
                    'attack_complexity': ('attackComplexity', 'L'),
                    'privileges_required': ('privilegesRequired', 'N'),
                    'user_interaction': ('userInteraction', 'N'),
                    'scope': ('scope', 'U'),
                    'confidentiality': ('confidentialityImpact', 'N'),
                    'integrity': ('integrityImpact', 'N'),
                    'availability': ('availabilityImpact', 'N')
                }.items()
            })

            return CVSSResult(
                cvss_score=cvss_data.get('baseScore', 0.0),
                cvss_vector=cvss_data.get('vectorString', 'UNKNOWN'),
                severity=cvss_data.get('baseSeverity', 'UNKNOWN'),
                confidence="high",
                source="nvd_api",
                validated=True,
                metrics=metrics,
                timestamp=datetime.now().isoformat()
            )

        except (requests.exceptions.RequestException, KeyError, IndexError, json.JSONDecodeError) as e:
            logger.error(f"NVD API error for {cve}: {e}")
            return None

    def _estimate_with_llm(self, description: str, cve: Optional[str]) -> Optional[CVSSResult]:
        """Estimate CVSS metrics using LLM reasoning"""
        try:
            prompt = f"""Analyze this vulnerability{f' (CVE: {cve})' if cve else ''} and estimate CVSS v3.1 metrics:

Vulnerability Description:
{description}

Return ONLY valid JSON with these exact keys (single letter values only):
{{
  "attack_vector": "N|A|L|P",
  "attack_complexity": "L|H",
  "privileges_required": "N|L|H",
  "user_interaction": "N|R",
  "scope": "U|C",
  "confidentiality": "N|L|H",
  "integrity": "N|L|H",
  "availability": "N|L|H"
}}

Guidelines:
- Network exploitable → AV:N
- Requires authentication → PR:L or PR:H
- User must click link → UI:R
- Data breach → C:H, Data modification → I:H, Service disruption → A:H
- Affects other components → S:C

Return only the JSON, no explanations."""

            # Use existing LLM infrastructure
            from classifier_v2 import _classify_with_openai_sdk
            response = _classify_with_openai_sdk({'description': description}, self.llm_provider, max_tokens=300)
            metrics_dict = json.loads(response) if isinstance(response, str) else response

            metrics = CVSSMetrics(**{k: metrics_dict.get(k, 'N') for k in [
                'attack_vector', 'attack_complexity', 'privileges_required',
                'user_interaction', 'scope', 'confidentiality', 'integrity', 'availability'
            ]})

            score = _compute_score_from_metrics(metrics)

            return CVSSResult(
                cvss_score=score,
                cvss_vector=metrics.to_vector_string(),
                severity=_score_to_severity(score),
                confidence="low",
                source="llm_estimated",
                validated=False,
                metrics=metrics,
                timestamp=datetime.now().isoformat()
            )
        except Exception as e:
            logger.error(f"LLM estimation error: {e}")
            return None


# Module-level helper functions
def _compute_score_from_metrics(metrics: CVSSMetrics) -> float:
    """Compute CVSS v3.1 base score from metrics using official formula"""
    # Get metric values from unified structure
    av = CVSS_METRIC_VALUES['AV'].get(metrics.attack_vector, 0.85)
    ac = CVSS_METRIC_VALUES['AC'].get(metrics.attack_complexity, 0.77)
    pr = CVSS_METRIC_VALUES['PR'][metrics.scope].get(metrics.privileges_required, 0.85)
    ui = CVSS_METRIC_VALUES['UI'].get(metrics.user_interaction, 0.85)

    impact_vals = CVSS_METRIC_VALUES['IMPACT']
    c = impact_vals.get(metrics.confidentiality, 0.0)
    i = impact_vals.get(metrics.integrity, 0.0)
    a = impact_vals.get(metrics.availability, 0.0)

    # Compute ISS and Impact
    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if metrics.scope == 'U':
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    if impact <= 0:
        return 0.0

    # Compute Exploitability and Base Score
    exploitability = 8.22 * av * ac * pr * ui
    base_score = min((1.08 if metrics.scope == 'C' else 1.0) * (impact + exploitability), 10)

    return round(base_score * 10 + 0.000001) / 10


def _score_to_severity(score: float) -> str:
    """Convert CVSS score to severity rating using threshold ranges"""
    return next((sev for thresh, sev in SEVERITY_RANGES if score < thresh), "Critical")


# Public API functions
def compute_cvss(
    cve: Optional[str] = None,
    description: str = "",
    existing_score: Optional[float] = None,
    force_refresh: bool = False
) -> CVSSResult:
    """Convenience function - creates calculator instance and computes CVSS"""
    return CVSSCalculator().compute_cvss(cve, description, existing_score, force_refresh)


def validate_cvss(cve: str, reported_score: float) -> Dict[str, Any]:
    """Convenience function - validates score against NVD"""
    return CVSSCalculator().validate_cvss(cve, reported_score)


def enrich_finding_with_cvss(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Enrich a vulnerability finding with computed/validated CVSS"""
    result = compute_cvss(
        cve=finding.get("cve"),
        description=finding.get("description", ""),
        existing_score=finding.get("cvss")
    )

    enriched = finding.copy()
    enriched.update({
        "cvss_computed": result.cvss_score,
        "cvss_vector": result.cvss_vector,
        "cvss_severity": result.severity,
        "cvss_confidence": result.confidence,
        "cvss_source": result.source,
        "cvss_validated": result.validated
    })
    return enriched


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="CVSS Calculator CLI")
    parser.add_argument("--cve", help="CVE identifier (e.g., CVE-2020-1938)")
    parser.add_argument("--description", help="Vulnerability description")
    parser.add_argument("--score", type=float, help="Existing CVSS score")
    parser.add_argument("--validate", action="store_true", help="Validate existing score")
    parser.add_argument("--force-refresh", action="store_true", help="Skip cache")

    args = parser.parse_args()

    if args.validate and args.cve and args.score:
        result = validate_cvss(args.cve, args.score)
        print(json.dumps(result, indent=2))
    elif args.cve or args.description:
        result = compute_cvss(
            cve=args.cve,
            description=args.description or "",
            existing_score=args.score,
            force_refresh=args.force_refresh
        )
        print(json.dumps(result.to_dict(), indent=2))
    else:
        parser.print_help()

import json
import os
import subprocess
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory


@dataclass
class Snapshot:
    cves: list[dict] = field(default_factory=list)
    kev: dict[str, dict] | None = None
    counts: dict[str, int] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def kev_additions(self, start: date, end: date):
        if self.kev is None:
            return None
        return sum(start.isoformat() <= item["dateAdded"] <= end.isoformat()
                   for item in self.kev.values())


def report(cache, command, *args):
    path = cache / f"{command}.json"
    result = subprocess.run(
        ["threatpulse", command, *args, "--format", "json", "--output", str(path)],
        env={**os.environ, "THREATPULSE_CACHE_DIR": str(cache)},
        capture_output=True,
        timeout=180,
    )
    if result.returncode not in (0, 1) or not path.is_file():
        raise ValueError("Unusable ThreatPulse report")
    return json.loads(path.read_text(encoding="utf-8"))


def collect(days):
    from threatpulse.cache import Cache
    from threatpulse.http import HTTP, FetchError
    from threatpulse.sources import IOC_SOURCES, KEV

    snapshot = Snapshot()
    with TemporaryDirectory(prefix="zerodayradar-") as folder:
        path = Path(folder)
        cache = Cache(path)
        try:
            update = report(path, "update")
            statuses = {row["source"]: row for row in update["sources"]}
        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
            snapshot.warnings.append("No se pudo completar la actualización de ThreatPulse-IOC.")
            statuses = {}
            with HTTP() as http:
                for source in IOC_SOURCES:
                    try:
                        result = cache.refresh(source, http)
                        statuses[source.name] = {"error": result.error}
                    except (OSError, ValueError, TypeError, EOFError, FetchError):
                        statuses[source.name] = {"error": True}
        for source in IOC_SOURCES:
            name = "CERT Polonia" if source.key == "cert-pl" else source.name
            row = statuses.get(source.name, {})
            if row.get("error"):
                snapshot.warnings.append(f"No se pudo actualizar {name}.")
            try:
                indicators = cache.read(source)
            except FetchError:
                if not row.get("error"):
                    snapshot.warnings.append(f"No hay datos de {name}.")
                continue
            snapshot.counts[name] = sum(
                len(group) for group in
                (indicators.ips, indicators.domains, indicators.urls, indicators.networks)
            )
        try:
            recent = report(path, "cves", "--days", str(days))
            if recent.get("error"):
                snapshot.warnings.append("NVD no está disponible; no se generaron CVEs nuevas.")
            else:
                snapshot.cves = recent["cves"]
            if recent.get("kev_refresh_error") or recent.get("kev_status") == "unavailable":
                snapshot.warnings.append("No se pudo actualizar CISA KEV; la cobertura puede faltar.")
        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
            snapshot.warnings.append("No se pudo leer el informe de CVEs de ThreatPulse-IOC.")
        try:
            raw, _ = cache.paths(KEV)
            rows = json.loads(raw.read_text(encoding="utf-8-sig"))["vulnerabilities"]
            snapshot.kev = {item["cveID"]: item for item in rows}
            for item in rows:
                date.fromisoformat(item["dateAdded"])
        except (OSError, ValueError, KeyError, TypeError):
            snapshot.kev = None
    return snapshot

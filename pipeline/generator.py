import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from urllib.parse import urlencode

import yaml

from iocs import URL, UnsafeContent, validate, validate_post

NVD = "https://nvd.nist.gov/vuln/detail/"
CISA = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
ACTION = "Si usan el producto, apliquen la actualización de seguridad del fabricante."
RADAR_ACTION = "Prioricen las actualizaciones de productos afectados."
RADAR_PERIOD = timedelta(days=7)
MONTHS_ES = ("enero", "febrero", "marzo", "abril", "mayo", "junio",
             "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre")
FORMATS = ("alerta", "radar", "analisis", "noticia")
SUMMARY_LIMIT = 360


def utf16_length(text):
    return len(text.encode("utf-16-le")) // 2


@dataclass
class Draft:
    slug: str
    title: str
    summary: str
    format: str
    cves: list[str]
    vendors: list[str]
    severity: str
    kev: bool
    sources: list[dict]
    body: str
    x_text: str

    @property
    def image(self):
        if self.format == "noticia" and re.fullmatch(r"noticia-[a-f0-9]{24}", self.slug):
            return f"noticias/{self.slug}.png"
        return None

    def markdown(self, day, settings, *, published_at=None):
        if self.format not in FORMATS:
            raise ValueError("Invalid publication format")
        if not self.title.strip() or len(self.title.strip()) > 160:
            raise UnsafeContent("Title exceeds blog limit")
        if not self.summary.strip() or utf16_length(self.summary.strip()) > SUMMARY_LIMIT:
            raise UnsafeContent("Summary exceeds blog limit")
        published_at = published_at if published_at is not None else datetime.combine(day, time(), UTC)
        frontmatter = dict(
            title=self.title, date=published_at.isoformat(), format=self.format, summary=self.summary,
            cves=self.cves, vendors=self.vendors, severity=self.severity, kev=self.kev,
            sources=self.sources,
        )
        if self.image:
            frontmatter["image"] = self.image
        post = "---\n" + yaml.safe_dump(frontmatter, allow_unicode=True, sort_keys=False)
        post += "---\n\n" + self.body + "\n"
        validate_post(post, settings.trusted_hosts)
        return post

    def intent(self, settings):
        validate(self.x_text, settings.trusted_hosts)
        return "https://x.com/intent/post?" + urlencode(dict(text=self.x_text))


def severity(score):
    if score is None:
        return "baja"
    return next(label for threshold, label in (
        (9, "critica"), (7, "alta"), (4, "media"), (0, "baja")
    ) if score >= threshold)


def matches_alias(alias, text):
    separators = r"[-_:\s]+"
    words = re.escape(re.sub(separators, " ", alias))
    return re.search(rf"(?<!\w){words}(?!\w)", re.sub(separators, " ", text), re.I)


def match_vendors(text, settings):
    return [vendor for vendor, products in settings.watchlist.items()
            if any(matches_alias(product, text) for product in products)]


def opening(description):
    return re.split(r"(?<=[.!?])\s+(?=[A-Z])", description.strip(), maxsplit=1)[0]


def describe(row, snapshot, settings):
    details = (snapshot.kev or {}).get(row["id"], {})
    description = opening(row["description"])
    subject = re.split(
        r"\b(?:contains?|has|includes?|allows?|running on|on|for)\b", description,
        maxsplit=1, flags=re.I,
    )[0]
    attribution = f"{details.get('vendorProject', '')} {details.get('product', '')}" if details else subject
    vendors = match_vendors(attribution, settings)
    if "sudo" in vendors:
        product_match = (re.fullmatch(r"sudo(?:\s+\d[\w.]*)?", details.get("product") or "", re.I)
                         if details else re.match(
                             r"^(?:in\s+)?sudo(?=\s+(?:(?:before|through|prior|contains?|has|allows?)\b|\d)|$)",
                             description, re.I))
        if not product_match:
            vendors.remove("sudo")
    product = details.get("product") or "producto afectado"
    if vendors:
        product = details.get("product") or next((
            term for term in sorted(settings.watchlist[vendors[0]], key=len, reverse=True)
            if matches_alias(term, subject)
        ), vendors[0])
    return vendors, product


def score_text(row):
    return str(row["cvss"]) if row["cvss"] is not None else "sin puntaje"


def priority(row, vendors):
    return (not bool(row["kev"]), not bool(vendors), -(row["cvss"] or 0), row["id"])


def x_length(value):
    parts = URL.split(value)
    return 23 * (len(parts) - 1) + sum(
        1 if ord(char) <= 0x10FF or 0x2000 <= ord(char) <= 0x200D
        or 0x2010 <= ord(char) <= 0x201F or 0x2032 <= ord(char) <= 0x2037 else 2
        for part in parts for char in part
    )


def x_copy(head, context, action, link, hashtags):
    footer = f"{link}\n{' '.join(hashtags)}" if hashtags else link
    return "\n\n".join(part for part in (head, context, action, footer) if part)


class XCopyTooLong(UnsafeContent):
    pass


def vendor_hashtag(vendor):
    return "#" + "".join(vendor.split())


def x_template(head, context, product_names, action, link, hashtags, *, kev="", compact_kev=""):
    def render():
        details = " ".join(part for part in (context, kev) if part)
        return x_copy(head, details, action, link, hashtags)

    result = render()
    if x_length(result) <= 280:
        return result
    context = ""
    for product, vendor in product_names:
        if x_length(render()) > 280 and x_length(vendor) < x_length(product):
            head = head.replace(product + ":", vendor + ":", 1)
            product = vendor
        if len(hashtags) > 1 and re.search(rf"(?<!\w){re.escape(vendor)}(?!\w)", product, re.I):
            hashtags = [tag for tag in hashtags if tag != vendor_hashtag(vendor)]
    while x_length(render()) > 280 and len(hashtags) > 1:
        hashtags = hashtags[:-1]
    if x_length(render()) > 280 and compact_kev:
        kev = compact_kev
    result = render()
    if x_length(result) > 280:
        raise XCopyTooLong("X template exceeds 280 weighted characters")
    return result


def minimal_alert_x_copy(head, short_head, action, fallback_action, link, kev):
    result = x_copy(head, kev, action, link, [])
    if x_length(result) <= 280:
        return result
    for title in (head, short_head):
        result = x_copy(title, kev, fallback_action, link, [])
        if x_length(result) <= 280:
            return result
    return x_copy("ALERTA", kev, fallback_action, link, [])


def escape(value):
    return re.sub(r"([\\&<>*_{}|\x60\[\]])", lambda m: f"&#{ord(m[0])};", value)


def sources(cves):
    return [dict(name=f"NVD: {cve}", url=NVD + cve) for cve in cves] + [
        dict(name="CISA KEV", url=CISA)
    ]


def glossary():
    return "Consulten las definiciones de CVE, CVSS, KEV e IOC en el glosario."


def check_row(row, settings):
    if not CVE_ID.fullmatch(row["id"]):
        raise UnsafeContent("invalid CVE ID")
    validate(row["description"], settings.trusted_hosts)
    quote = opening(row["description"])
    if not quote or re.search(r"(?i)\b(?:by|via|using|through|payload|commands?)\b|[<>{};]", quote):
        raise UnsafeContent("NVD opening is missing or describes a reproduction method")
    return quote


def x_impact(description, fallback):
    if re.search(r"\b(?:contains|has|includes) an authentication bypass vulnerability\b",
                 description, re.I) and not re.search(r"\b(?:no|not|never|without)\b", description, re.I):
        return "La falla permite eludir la autenticación."
    return fallback


def alert(row, vendors, product, settings, day):
    description = check_row(row, settings)
    cve = row["id"]
    slug = cve.lower()
    score = score_text(row)
    kev = {True: "En CISA KEV: se explota.", False: "Sin explotación conocida según CISA KEV.",
           None: "Estado en CISA KEV no disponible."}[row["kev"]]
    x_kev = "Sin explotación conocida." if row["kev"] is False else kev
    compact_kev = {True: "En CISA KEV.", False: "No figura en CISA KEV.",
                   None: "CISA KEV: sin datos."}[row["kev"]]
    title = f"Alerta | {product}: {cve}"
    summary = f"{product}: CVSS {score}. {kev}"
    references = sources([cve])
    reviewed = settings.remediations.get(cve)
    action = ACTION
    if reviewed:
        action = reviewed["action"].strip().rstrip(".") + "."
        references.append(dict(name="Aviso del fabricante", url=reviewed["url"]))
    impact = next((label for key, label in (
        ("denial of service", "Riesgo de interrupción del servicio."),
        ("information disclosure", "Riesgo de divulgación de información."),
        ("privilege escalation", "Riesgo de elevación de privilegios."),
        ("code execution", "Riesgo de ejecución de código."),
    ) if key in description.lower()), "Revisen si usan una versión afectada.")
    quote = "\n".join(f"> {escape(line)}" for line in description.splitlines())
    body = (
        f"{escape(summary)}\n\n{impact} "
        "Consulten las versiones afectadas en el aviso del fabricante.\n\n"
        f"Descripción de NVD (extracto en inglés):\n\n{quote}\n\n"
        f"{glossary()}\n\n## Qué hacer\n\n{action}"
    )
    x_head = f"ALERTA | {product}: {cve} (CVSS {score})"
    x_action = f"Qué hacer: {action}"
    x_link = settings.post_url(slug, "x")
    try:
        x_text = x_template(
            x_head, x_impact(description, impact), [(product, vendors[0])] if vendors else [], x_action,
            x_link, [vendor_hashtag(v) for v in vendors[:1]] + ["#CVE", "#ciberseguridad"],
            kev=x_kev, compact_kev=compact_kev,
        )
    except XCopyTooLong:
        fallback = "revisen las medidas en el post." if reviewed else ACTION
        x_text = minimal_alert_x_copy(
            x_head, f"ALERTA | {cve} (CVSS {score})", x_action, f"Qué hacer: {fallback}", x_link, compact_kev,
        )
    draft = Draft(slug, title, summary, "alerta", [cve], vendors, severity(row["cvss"]),
                  row["kev"] is True, references, body, x_text)
    draft.markdown(day, settings)
    draft.intent(settings)
    return draft


def radar_window(day):
    return day - RADAR_PERIOD, day - timedelta(days=1)


def radar_x_title(start, end):
    first = str(start.day)
    if (start.year, start.month) != (end.year, end.month):
        first += f" de {MONTHS_ES[start.month - 1]}"
    if start.year != end.year:
        first += f" de {start.year}"
    return f"Radar semanal | {first} al {end.day} de {MONTHS_ES[end.month - 1]} de {end.year}"


def radar_x_text(start, end, summary, highlights, link):
    head = radar_x_title(start, end)
    cta = "Top 10 y qué hacer:"
    hashtags = ["#ZeroDayRadar", "#LATAM"]
    for action, product_field, tags in (
        (f"{RADAR_ACTION} {cta}", "product", hashtags),
        (cta, "product", hashtags),
        (cta, "vendor", hashtags),
        (cta, None, hashtags),
        (cta, None, hashtags[:-1]),
    ):
        context = summary
        if highlights:
            lines = [
                f"- {item['cve']}{', ' + item[product_field] if product_field else ''} ({item['score']})"
                for item in highlights
            ]
            context = "\n".join([f"{summary} Prioridad LATAM:", *lines])
        result = x_copy(head, context, action, link, tags)
        if x_length(result) <= 280:
            return result
    raise UnsafeContent("X template exceeds 280 weighted characters")


def radar(snapshot, settings, day, baseline):
    start, end = radar_window(day)
    year, week, _ = day.isocalendar()
    slug = f"radar-{year}-s{week:02d}"
    rows = sorted(
        (row for row in snapshot.cves if start.isoformat() <= row["published"][:10] <= end.isoformat()),
        key=lambda row: (-(row["cvss"] or 0), row["id"]),
    )[:10]
    start_label, end_label = start.strftime("%d/%m"), end.strftime("%d/%m/%Y")
    title = f"Radar semanal | {start_label} al {end_label}"
    additions = snapshot.kev_additions(start, end)
    summary = (f"{additions} CVEs nuevas en CISA KEV." if additions is not None
               else "Altas de la semana en CISA KEV: sin datos.")
    lines, top, vendors = [], [], []
    for row in rows:
        if not CVE_ID.fullmatch(row["id"]):
            raise UnsafeContent("invalid CVE ID")
        matches, product = describe(row, snapshot, settings)
        vendors.extend(matches)
        cvss = score_text(row)
        kev_label = {True: " · en CISA KEV", False: "", None: " · estado KEV sin datos"}[row["kev"]]
        lines.append(f"- {row['id']}, {escape(product)} (CVSS {cvss}){kev_label}")
        if matches and len(top) < 2:
            top.append(dict(cve=row["id"], product=product, vendor=matches[0], score=cvss))
    cves = [row["id"] for row in rows]
    trends = []
    for name, count in sorted(snapshot.counts.items()):
        change = f" (variación: {count - baseline[name]:+d})" if name in baseline else ""
        trends.append(f"- {name}: {count} registros{change}")
    body = "\n\n".join((
        summary, "## CVEs de la semana por CVSS",
        "\n".join(lines) or "No hay CVEs disponibles para esta semana.",
        "## Indicadores agregados por fuente",
        "\n".join(trends) or "No hay conteos disponibles.",
        glossary(), f"## Qué hacer\n\n{RADAR_ACTION}",
    ))
    x_text = radar_x_text(start, end, summary, top, settings.post_url(slug, "x"))
    biggest = rows[0]["cvss"] if rows else None
    draft = Draft(slug, title, summary, "radar", cves, list(dict.fromkeys(vendors)),
                  severity(biggest), any(row["kev"] is True for row in rows),
                  sources(cves), body, x_text)
    draft.markdown(day, settings)
    draft.intent(settings)
    return draft


def candidates(snapshot, settings, day, baseline, *, cve=None):
    warnings = []
    start = day - timedelta(days=settings.alert_days - 1)
    ranked = []
    rows = [row for row in snapshot.cves if row["id"] == cve] if cve else snapshot.cves
    if cve and not rows:
        return [], [f"No se encontró {cve} en el informe de ThreatPulse-IOC."]
    for row in rows:
        vendors, product = describe(row, snapshot, settings)
        if cve and not (row["kev"] or vendors):
            return [], [f"{cve} no coincide con la lista de vigilancia."]
        recent = start.isoformat() <= row["published"][:10] <= day.isoformat()
        eligible = row["kev"] or (vendors and (row["cvss"] or 0) >= settings.alert_min_cvss)
        if cve or (recent and eligible):
            ranked.append((priority(row, vendors), row, vendors, product))
    drafts = []
    for _, row, vendors, product in sorted(ranked, key=lambda item: item[0]):
        try:
            drafts.append(alert(row, vendors, product, settings, day))
        except UnsafeContent:
            warnings.append("Se omitió una alerta por la regla de contenido público seguro.")
    if not cve and day.weekday() == 6:
        try:
            drafts.append(radar(snapshot, settings, day, baseline))
        except UnsafeContent:
            warnings.append("Se omitió el Radar por la regla de contenido público seguro.")
    return drafts, list(dict.fromkeys(warnings))

"""CVE scans reconcile successful targets without losing data on scan errors."""


def _vuln(cve, pkg="pkg", severity="HIGH"):
    return {"cve": cve, "pkg": pkg, "installed": "1", "fixed": "2",
            "severity": severity, "title": "test vulnerability"}


def _seed(conn, cve, image, pkg="pkg"):
    conn.execute(
        "INSERT INTO vulnerabilities(cve,image,pkg,installed,severity,first_seen,last_seen) "
        "VALUES(?,?,?,?,?,?,?)", (cve, image, pkg, "1", "HIGH", 1, 1)
    )


def test_run_scan_reconciles_successful_targets(tmp_path, monkeypatch):
    from secwatch import config, cvewatch, db

    monkeypatch.setattr(config, "DB_PATH", tmp_path / "secwatch.db")
    monkeypatch.setattr(config, "CVE_SCAN_HOST", True)
    conn = db.connect()
    _seed(conn, "CVE-OLD-HOST", "host: Old Linux")
    _seed(conn, "CVE-REMOVED-PKG", "host: Test Linux")
    _seed(conn, "CVE-REMOVED-IMAGE", "old:image")
    _seed(conn, "CVE-REMOVED-FINDING", "live:image")
    conn.commit()

    monkeypatch.setattr(cvewatch, "fetch_kev", lambda: {"CVE-HOST"})
    monkeypatch.setattr(cvewatch, "scan_rootfs",
                        lambda: ("host: Test Linux", [_vuln("CVE-HOST")]))
    monkeypatch.setattr(cvewatch, "running_images", lambda: ["live:image"])
    monkeypatch.setattr(cvewatch, "scan_image",
                        lambda image: [_vuln("CVE-LIVE", severity="CRITICAL")])

    summary = cvewatch.run_scan(conn, now=10)
    rows = {(r["cve"], r["image"]) for r in conn.execute(
        "SELECT cve,image FROM vulnerabilities")}
    assert rows == {("CVE-HOST", "host: Test Linux"), ("CVE-LIVE", "live:image")}
    assert summary == {"images": 1, "host_scanned": True, "findings": 2,
                       "kev": 1, "new_kev": 0, "scanned_at": 10}


def test_run_scan_preserves_findings_when_target_scan_fails(tmp_path, monkeypatch):
    from secwatch import config, cvewatch, db

    monkeypatch.setattr(config, "DB_PATH", tmp_path / "secwatch.db")
    monkeypatch.setattr(config, "CVE_SCAN_HOST", False)
    conn = db.connect()
    _seed(conn, "CVE-KEEP", "live:image")
    conn.commit()

    monkeypatch.setattr(cvewatch, "fetch_kev", set)
    monkeypatch.setattr(cvewatch, "running_images", lambda: ["live:image"])
    monkeypatch.setattr(cvewatch, "scan_image", lambda image: None)

    cvewatch.run_scan(conn, now=10)
    assert conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0] == 1

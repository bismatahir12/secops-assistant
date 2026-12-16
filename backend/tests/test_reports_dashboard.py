async def test_demo_seed_populates_everything(client, auth):
    r = await client.post("/demo/seed", headers=auth)
    assert r.json() == {"runbooks": 5, "systems": 5, "alerts": 14}
    again = await client.post("/demo/seed", headers=auth)
    assert again.json()["alerts"] == 0  # idempotent

    alerts = (await client.get("/alerts?limit=200", headers=auth)).json()
    assert len(alerts) == 14
    verdicts = {a["verdict"] for a in alerts}
    assert {"true_positive", "false_positive", "needs_review"} <= verdicts
    assert sum(1 for a in alerts if a["verdict"] is None) == 2  # newest two left for the demo

    tps = (await client.get("/alerts?verdict=true_positive", headers=auth)).json()
    assert tps and all(a["verdict"] == "true_positive" for a in tps)


async def test_dashboard_summary(client, auth):
    empty = (await client.get("/dashboard/summary", headers=auth)).json()
    assert empty["totals"]["alerts"] == 0 and len(empty["timeline"]) == 14

    await client.post("/demo/seed", headers=auth)
    s = (await client.get("/dashboard/summary?days=30", headers=auth)).json()
    assert s["totals"]["alerts"] == 14 and s["totals"]["open_incidents"] >= 3
    assert s["totals"]["uninvestigated"] == 2 and 0 < s["totals"]["false_positive_rate"] < 1
    assert sum(p["count"] for p in s["timeline"]) == 14
    assert s["top_source_ips"][0][0] == "198.51.100.23"  # the repeat offender
    assert s["open_incidents"][0]["severity"] == "critical"


async def test_report_generation_and_scoping(client, auth, other_auth):
    await client.post("/demo/seed", headers=auth)
    r = await client.post("/reports", json={"days": 30}, headers=auth)
    assert r.status_code == 201
    md = r.json()["markdown"]
    for section in ("## Executive summary", "## Open confirmed incidents", "## Alert volume",
                    "## MITRE ATT&CK techniques observed", "## Recommended follow-ups"):
        assert section in md
    assert "real threat(s)" in md and "false positive" in md
    assert r.json()["stats"]["total_alerts"] == 14

    rid = r.json()["id"]
    assert (await client.get(f"/reports/{rid}", headers=auth)).status_code == 200
    assert (await client.get(f"/reports/{rid}", headers=other_auth)).status_code == 404
    assert (await client.get("/reports", headers=other_auth)).json() == []

    empty = (await client.post("/reports", json={"days": 7}, headers=other_auth)).json()
    assert "No alerts were received" in empty["markdown"]


async def test_report_for_single_system_rejects_foreign_system(client, auth, other_auth, system):
    r = await client.post("/reports", json={"system_id": system["id"], "days": 7}, headers=other_auth)
    assert r.status_code == 404

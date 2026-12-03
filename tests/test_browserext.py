"""Tarayıcı uzantısı denetimi: sahte profil klasörleriyle."""
import json
import os

import browserext

ID1 = "a" * 32          # mağaza uzantısı
ID2 = "b" * 32          # elle yüklenmiş, geniş izinli
ID3 = "c" * 32          # kurum ilkesi
ID4 = "d" * 32          # bileşen (atlanır)


def w(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f)


def make_profile(root, browser_parts=("Google", "Chrome", "User Data"), pdir="Default"):
    ud = os.path.join(root, *browser_parts)
    prof = os.path.join(ud, pdir)
    w(os.path.join(ud, "Local State"), {"profile": {"info_cache": {pdir: {"name": "Kişi 1"}}}})
    # 1: mağaza uzantısı, adı __MSG__ ile
    w(os.path.join(prof, "Extensions", ID1, "1.0_0", "manifest.json"),
      {"name": "__MSG_appName__", "version": "1.0", "default_locale": "en", "permissions": ["storage"]})
    w(os.path.join(prof, "Extensions", ID1, "1.0_0", "_locales", "en", "messages.json"), {"appName": {"message": "Güzel Not Defteri"}})
    # 2: elle yüklenmiş, her yerde betik + webRequest + cookies
    w(os.path.join(prof, "Extensions", ID2, "2.5", "manifest.json"),
      {"name": "Yardımcı", "version": "2.5", "permissions": ["webRequest", "cookies", "https://*/*"],
       "content_scripts": [{"matches": ["<all_urls>"], "js": ["a.js"]}]})
    w(os.path.join(prof, "Extensions", ID3, "3.0", "manifest.json"), {"name": "Kurum", "version": "3.0"})
    w(os.path.join(prof, "Extensions", ID4, "1", "manifest.json"), {"name": "Bileşen", "version": "1"})
    w(os.path.join(prof, "Secure Preferences"), {"extensions": {"settings": {
        ID1: {"location": 1, "from_webstore": True, "state": 1, "path": ID1 + "/1.0_0"},
        ID2: {"location": 4, "from_webstore": False, "state": 1, "path": "C:/dev/yardimci",
              "active_permissions": {"api": ["debugger"], "explicit_host": [], "scriptable_host": ["<all_urls>"]}},
        ID3: {"location": 9, "state": 0, "disable_reasons": 1},
        ID4: {"location": 5},
        "bozuk": {"location": 1}}}})
    return ud, prof


def by_id(entries):
    return {e["id"]: e for e in entries}


def test_collect_reads_names_sources_enabled_and_skips_components(tmp_path):
    make_profile(str(tmp_path))
    es = browserext.collect(str(tmp_path))
    d = by_id(es)
    assert set(d) == {ID1, ID2, ID3}                         # bileşen ve bozuk kimlik atlandı
    a = d[ID1]
    assert a["name"] == "Güzel Not Defteri" and a["source"] == "store" and a["enabled"] and a["flags"] == []
    assert a["browser"] == "Chrome" and a["profile"] == "Kişi 1" and a["key"] == f"Chrome|Default|{ID1}"
    b = d[ID2]
    assert b["source"] == "manual" and b["path"].endswith("yardimci")
    assert set(b["flags"]) == {"tüm siteler", "tüm sitelerde içerik betiği", "webRequest", "cookies", "debugger"}
    assert d[ID3]["source"] == "policy" and d[ID3]["enabled"] is False


def test_missing_browser_and_broken_files_are_ignored(tmp_path):
    assert browserext.collect(str(tmp_path)) == []
    ud, prof = make_profile(str(tmp_path))
    with open(os.path.join(prof, "Secure Preferences"), "w") as f:
        f.write("{bozuk json")
    assert browserext.collect(str(tmp_path)) == []


def test_other_browsers_and_profiles(tmp_path):
    make_profile(str(tmp_path), ("Microsoft", "Edge", "User Data"), "Profile 2")
    es = browserext.collect(str(tmp_path))
    assert {e["browser"] for e in es} == {"Edge"} and es[0]["profile_dir"] == "Profile 2"
    assert browserext.manage_url(es[0]).startswith("edge://extensions/?id=")


def test_manage_url_rejects_bad_id():
    assert browserext.manage_url({"id": "x;calc", "scheme": "chrome"}) == ""


def test_unresolvable_msg_name_falls_back_to_id(tmp_path):
    n = browserext.resolve_name({"name": "__MSG_yok__", "default_locale": "en"}, str(tmp_path), "kimlik")
    assert n == "kimlik"


def entry(key="Chrome|Default|" + ID1, **kw):
    e = {"key": key, "name": "Ek", "version": "1", "enabled": True, "source": "store", "browser": "Chrome", "profile": "Kişi 1",
         "apis": [], "hosts": [], "scripts": [], "flags": []}
    e.update(kw)
    return e


def test_first_run_is_silent_reference():
    cur = browserext.snapshot([entry(flags=["cookies"], apis=["cookies"], source="manual")])
    assert browserext.diff(None, cur) == ([], [])
    assert len(browserext.diff({}, cur)[0]) == 1          # önceki görüntü boşsa (tarayıcı yoktu) sonradan gelen uzantı yenidir


def test_no_change_no_noise_even_when_only_version_changes():
    a = browserext.snapshot([entry(apis=["storage"])])
    b = browserext.snapshot([entry(apis=["storage"], version="2")])
    assert browserext.diff(a, b) == ([], [])


def test_new_harmless_store_extension_is_only_an_event():
    prev = browserext.snapshot([entry()])
    cur = browserext.snapshot([entry(), entry(key="Chrome|Default|" + ID2, name="Yeni")])
    alerts, events = browserext.diff(prev, cur)
    assert alerts == [] and len(events) == 1 and "Yeni" in events[0][1]


def test_new_risky_or_manual_extension_alerts_with_levels():
    prev = browserext.snapshot([entry()])
    risky_store = entry(key="k2", name="R", flags=["cookies"], apis=["cookies"])
    manual_plain = entry(key="k3", name="M", source="manual")
    manual_risky = entry(key="k4", name="MR", source="manual", flags=["tüm siteler"], hosts=["<all_urls>"])
    alerts, _ = browserext.diff(prev, browserext.snapshot([entry(), risky_store, manual_plain, manual_risky]))
    lv = {a[3]: a[1] for a in alerts}
    assert lv == {"R": "warn", "M": "warn", "MR": "high"}
    assert all(a[0][0] == "ext" for a in alerts)


def test_permission_expansion_alerts_only_for_broad_permissions():
    prev = browserext.snapshot([entry(apis=["storage"])])
    harmless = browserext.snapshot([entry(apis=["storage", "alarms"])])
    a, ev = browserext.diff(prev, harmless)
    assert a == [] and "alarms" in ev[0][1]
    broad = browserext.snapshot([entry(apis=["storage", "webRequest"], flags=["webRequest"])])
    a, _ = browserext.diff(prev, broad)
    assert len(a) == 1 and "webRequest" in a[0][2] and a[0][1] == "warn"
    broad_manual = browserext.snapshot([entry(apis=["webRequest"], flags=["webRequest"], source="manual")])
    assert browserext.diff(prev, broad_manual)[0][0][1] == "high"


def test_removed_and_reenabled_are_events_and_empty_list_is_ignored():
    prev = browserext.snapshot([entry(enabled=False), entry(key="k2", name="Gitti")])
    cur = browserext.snapshot([entry(enabled=True)])
    alerts, events = browserext.diff(prev, cur)
    assert alerts == [] and any("kaldırıldı" in m for _, m in events) and any("yeniden etkinleştirildi" in m for _, m in events)
    assert browserext.diff(prev, {}) == ([], [])


def test_snapshot_is_json_serialisable():
    json.dumps(browserext.snapshot([entry(apis=["a"], hosts=["<all_urls>"], scripts=["*://*/*"])]))

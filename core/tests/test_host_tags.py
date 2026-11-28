"""Host tags — the rules that hold without a database (libs/hosttags).

  * a tag is key=value in a fixed format, one value per key;
  * a selector is pairs ANDed, has one canonical spelling, and an empty or
    contradictory one is refused — never read as "every host";
  * effective tags: own, then the nearest group, ties by group name — the
    deterministic rule access-by-tag is decided on.

End to end (real PostgreSQL, the real endpoints and grants) is
test_host_tags_db.py.
"""

from __future__ import annotations

import pytest

from libs import hosttags as ht


# ── format ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("key,value", [
    ("env", "prod"), ("app", "payments"), ("team", "dba"), ("k8s.io-zone_1", "eu-West-1"),
    ("a", "b"), ("x" * 63, "y" * 128), ("owner", "team/dba"), ("port", "10.0.0.1:22"), ("9lives", "0"),
])
def test_valid_pairs(key, value):
    assert ht.check_pair(key, value) == (key, value)


@pytest.mark.parametrize("key", ["", "env\n", "Env", "ENV", "-env", "_env", ".env", "e nv", "env=", "e,nv", "x" * 64, "é"])
def test_invalid_keys(key):
    with pytest.raises(ht.TagError):
        ht.check_pair(key, "prod")


@pytest.mark.parametrize("value", ["", "-prod", "/prod", "pr od", "a,b", "a=b", "y" * 129, "prod\n", "ü", "a;b"])
def test_invalid_values(value):
    with pytest.raises(ht.TagError):
        ht.check_pair("env", value)


def test_tags_of_a_host_are_checked_and_capped():
    assert ht.validate_tags({"env": "prod", "app": "x"}) == {"app": "x", "env": "prod"}
    assert ht.validate_tags(None) == {}
    with pytest.raises(ht.TagError):
        ht.validate_tags({"env": "prod", "Bad": "x"})
    with pytest.raises(ht.TagError):
        ht.validate_tags({"env": 1})
    with pytest.raises(ht.TagError):
        ht.validate_tags([("env", "prod")])
    with pytest.raises(ht.TagError):
        ht.validate_tags({f"k{i}": "v" for i in range(ht.MAX_TAGS + 1)})


# ── selectors ────────────────────────────────────────────────────────────────

def test_selector_is_canonical():
    assert ht.canonical_selector("env=prod,app=payments") == "app=payments,env=prod"
    assert ht.canonical_selector(" env = prod , app=payments ") == "app=payments,env=prod"
    assert ht.parse_selector("team=dba") == {"team": "dba"}


@pytest.mark.parametrize("bad", ["", " ", ",", "env", "env=", "=prod", "env=prod,", ",env=prod",
                                 "env=prod,,app=x", "Env=prod", "env=prod,env=dev", "env=prod;app=x",
                                 ",".join(f"k{i}=v" for i in range(ht.MAX_SELECTOR_PAIRS + 1))])
def test_bad_selectors_are_refused(bad):
    with pytest.raises(ht.TagError):
        ht.parse_selector(bad)


def test_selector_list_dedupes_by_canonical_form():
    assert ht.canonical_selectors(["env=prod,app=x", "app=x,env=prod", "team=dba"]) == ["app=x,env=prod", "team=dba"]
    assert ht.canonical_selectors(None) == []
    with pytest.raises(ht.TagError):
        ht.canonical_selectors(["env=prod", "nope"])


def test_selector_pairs_are_anded():
    sel = ht.parse_selector("env=prod,app=payments")
    assert ht.matches(sel, {"env": "prod", "app": "payments", "team": "dba"})
    assert not ht.matches(sel, {"env": "prod"})
    assert not ht.matches(sel, {"env": "prod", "app": "web"})
    assert not ht.matches(sel, {"env": "Prod", "app": "payments"}), "values are case-sensitive"


def test_an_empty_selector_matches_nothing():
    assert not ht.matches({}, {"env": "prod"})
    assert not ht.matches({}, {})


# ── inheritance ──────────────────────────────────────────────────────────────

#   Prod (env=prod, team=ops)
#    └ Web (app=web, team=web)
#       └ WebEU (region=eu)
#   Dev (env=dev)
PARENTS = {"prod": None, "web": "prod", "webeu": "web", "dev": None, "zz": None, "aa": None}
NAMES = {"prod": "Prod", "web": "Web", "webeu": "WebEU", "dev": "Dev", "zz": "Alpha", "aa": "Zulu"}
GTAGS = {"prod": {"env": "prod", "team": "ops"}, "web": {"app": "web", "team": "web"},
         "webeu": {"region": "eu"}, "dev": {"env": "dev"},
         "zz": {"tier": "gold"}, "aa": {"tier": "silver"}}


def eff(own, groups):
    return ht.effective_tags(own, groups, PARENTS, GTAGS, NAMES)


def test_tags_flow_down_the_whole_tree():
    tags, src = eff({}, ["webeu"])
    assert tags == {"env": "prod", "team": "web", "app": "web", "region": "eu"}
    assert src == {"app": "web", "env": "prod", "region": "webeu", "team": "web"}


def test_nearest_group_wins_a_conflict():
    # team=ops on Prod (distance 3) loses to team=web on Web (distance 2)
    assert eff({}, ["webeu"])[0]["team"] == "web"
    assert eff({}, ["prod"])[0]["team"] == "ops"


def test_own_tag_beats_every_group():
    tags, src = eff({"env": "staging"}, ["webeu"])
    assert tags["env"] == "staging" and src["env"] is None


def test_distance_is_the_shortest_path():
    """In WebEU AND directly in Prod: Prod is at distance 1, so it beats Web (2)."""
    tags, src = eff({}, ["webeu", "prod"])
    assert tags["team"] == "ops" and src["team"] == "prod"


def test_a_tie_at_the_same_distance_goes_to_the_group_name_first_in_order():
    # zz is named "Alpha", aa is named "Zulu": the NAME decides, not the id, and
    # not the order the memberships were listed in.
    for order in (["zz", "aa"], ["aa", "zz"]):
        tags, src = eff({}, order)
        assert tags["tier"] == "gold" and src["tier"] == "zz"
    # two roots that disagree on env at distance 1: Dev < Prod by name
    assert eff({}, ["prod", "dev"])[0]["env"] == "dev"


def test_a_host_in_no_group_has_only_its_own_tags():
    assert eff({"env": "prod"}, []) == ({"env": "prod"}, {"env": None})
    assert eff({}, []) == ({}, {})


def test_inheritance_terminates_on_a_cycle():
    tags, _ = ht.effective_tags({}, ["a"], {"a": "b", "b": "a"}, {"a": {"x": "1"}, "b": {"x": "2", "y": "3"}})
    assert tags == {"x": "1", "y": "3"}


def test_removing_a_group_tag_removes_it_below():
    without = {**GTAGS, "prod": {"team": "ops"}}
    tags, _ = ht.effective_tags({}, ["webeu"], PARENTS, without, NAMES)
    assert "env" not in tags
    assert not ht.matches({"env": "prod"}, tags)

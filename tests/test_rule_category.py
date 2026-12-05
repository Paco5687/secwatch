"""Overview categories: every rule lands on the card that describes it.

kernwatch emits `kern_<category>` rules (kern_swap_exhausted, kern_oom, ...). They
matched no prefix and fell through to "edge", so the EDGE card read "needs review ·
kern_swap_exhausted" — a host memory condition shown as proxy traffic.
"""
from secwatch import web


def test_kernwatch_rules_are_system():
    for rule in ("kern_swap_exhausted", "kern_mem_stall", "kern_oom", "kern_iommu",
                 "kern_disk_full", "kern_io_stall", "kern_thermal"):
        assert web._rule_category(rule) == "system", rule


def test_existing_buckets_unchanged():
    assert web._rule_category("health_degraded") == "system"
    assert web._rule_category("task_died") == "system"
    assert web._rule_category("ssh_login") == "host"
    assert web._rule_category("exec_suspicious") == "host"
    assert web._rule_category("fim_change") == "files"
    assert web._rule_category("cve_new") == "cve"
    for rule in ("secret_probe", "scan", "flood", "privileged_access", "login_bruteforce"):
        assert web._rule_category(rule) == "edge", rule

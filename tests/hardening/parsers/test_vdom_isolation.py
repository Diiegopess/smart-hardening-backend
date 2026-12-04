import pytest

from app.hardening.parsers.fortios_conf_parser import FortiOSConfParser


MULTI_VDOM_BACKUP = """
#config-version=FGT60F-7.2.8-build1234:vdom=1
config global
    config system interface
        edit "root-port"
            set vdom "root"
            set allowaccess ssh
        next
        edit "contable-port"
            set vdom "CONTABLE"
            set allowaccess https
        next
    end
end
config vdom
    edit "root"
        config firewall policy
            edit 1
                set action accept
            next
        end
    next
    edit "CONTABLE"
        config firewall policy
            edit 2
                set action deny
            next
        end
    next
end
"""


@pytest.mark.unit
@pytest.mark.parametrize("vdom, interface", [("root", "root-port"), ("CONTABLE", "contable-port")])
def test_global_interface_table_is_segmented_by_owner_vdom(vdom, interface):
    result = FortiOSConfParser().parse(
        MULTI_VDOM_BACKUP,
        rules=[{"target_entity": "system/interface", "scope": "VDOM"}],
        target_vdom=vdom,
    )

    assert [item["name"] for item in result.cmdb_dump["system/interface"]["results"]] == [
        interface
    ]


@pytest.mark.unit
def test_unknown_vdom_does_not_fall_back_to_root_configuration():
    result = FortiOSConfParser().parse(
        MULTI_VDOM_BACKUP,
        rules=[{"target_entity": "firewall/policy", "scope": "VDOM"}],
        target_vdom="MISSING",
    )

    assert "firewall/policy" not in result.cmdb_dump

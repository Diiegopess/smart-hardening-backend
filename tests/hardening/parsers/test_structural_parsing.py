"""Regresiones de lectura estructural de backups FortiOS con fixtures sintéticos."""

import pytest

from app.hardening.api import HardeningAPI
from app.hardening.exceptions import ConfigParsingError
from app.hardening.parsers.fortios_conf_parser import FortiOSConfParser

STANDALONE_HEADER = (
    "#config-version=FGT60F-7.4.12-FW-build2902-250101:opmode=0:vdom=0:user=admin\n"
    "#conf_file_ver=1\n"
    "#buildno=2902\n"
    "#global_vdom=1\n"
)
MULTI_VDOM_HEADER = (
    "#config-version=FGT60F-7.4.12-FW-build2902-250101:opmode=0:vdom=1:user=admin\n"
    "#conf_file_ver=1\n"
    "#buildno=2902\n"
    "#global_vdom=1\n"
)

EMBEDDED_TEXT_BACKUP = STANDALONE_HEADER + r'''config system automation-action
    edit "accion-1"
        set action-type cli-script
        set script "config system global
    set hostname \"FW-FALSO\"
    set alias \"FGT60FTK22000077\"
end

config vdom
edit FALSA
next
end"
        set accprofile "super_admin"
    next
end
config system global
    set hostname "FW-SINTETICO"
    set admintimeout 10
end
config system replacemsg admin "pre_admin-disclaimer-text"
    set buffer "Linea 1

    indentada \\ barra
end"
end
config vpn certificate local
    edit "cert-sintetico"
        set certificate "-----BEGIN CERTIFICATE-----
QUJD
-----END CERTIFICATE-----"
        set comments 'it\'s'
        set range global
    next
end
config system interface
    edit "port1"
        set vdom "root"
        set ip 192.0.2.1 255.255.255.0
        set description "dos
lineas"
    next
end
'''

MULTI_VDOM_BACKUP = MULTI_VDOM_HEADER + """config vdom
edit root
next
edit VD2
next
end
config global
config system global
    set hostname "FW-GLOBAL"
    set admintimeout 10
end
config system interface
    edit "port1"
        set vdom "root"
    next
    edit "port2"
        set vdom "VD2"
    next
end
end
config vdom
edit root
config system settings
    set opmode nat
end
config firewall address
    edit "a-root"
    next
end
end
config vdom
edit VD2
config firewall address
    edit "a-vd2"
    next
end
next
end
"""


def _rule(entity: str, scope: str = "VDOM") -> dict:
    return {"target_entity": entity, "scope": scope}


def _results(raw: str, entity: str, scope: str = "VDOM", vdom: str = "root"):
    dump = FortiOSConfParser().parse(raw, rules=[_rule(entity, scope)], target_vdom=vdom).cmdb_dump
    return dump[entity]["results"]


def _section(raw: str, header: str):
    parser = FortiOSConfParser()
    lines = parser._preprocess_lines(raw)
    return parser._parse_block_content(parser._index_top_sections(lines)[header])


def test_multiline_quoted_values_are_data_not_cli_structure():
    actions = _results(EMBEDDED_TEXT_BACKUP, "system/automation-action")

    assert len(actions) == 1
    assert actions[0]["script"] == (
        'config system global\n    set hostname "FW-FALSO"\n    set alias "FGT60FTK22000077"\n'
        "end\n\nconfig vdom\nedit FALSA\nnext\nend"
    )
    assert actions[0]["accprofile"] == "super_admin"
    assert _results(EMBEDDED_TEXT_BACKUP, "system/global", "GLOBAL", "global")["admintimeout"] == 10


def test_multiline_values_preserve_blank_lines_indentation_and_backslashes():
    buffer = _section(EMBEDDED_TEXT_BACKUP, 'config system replacemsg admin "pre_admin-disclaimer-text"')
    assert buffer == {"buffer": "Linea 1\n\n    indentada \\ barra\nend"}

    certificates = _results(EMBEDDED_TEXT_BACKUP, "vpn/certificate/local")
    assert certificates == [
        {
            "name": "cert-sintetico",
            "certificate": "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----",
            "comments": "it's",
            "range": "global",
        }
    ]


def test_quote_escapes_do_not_close_or_extend_strings():
    raw = STANDALONE_HEADER + r'''config system global
    set pre-login-banner "a \"b\" c\\d \'e\'"
    set post-login-banner "termina en barra\\"
    set alias "ok"
    set hostname ''
    set admin-sport "C:\ruta"
end
'''
    record = _results(raw, "system/global", "GLOBAL", "global")

    assert record["pre-login-banner"] == "a \"b\" c\\d 'e'"
    assert record["post-login-banner"] == "termina en barra\\"
    assert record["alias"] == "ok"
    assert record["hostname"] == ""
    assert record["admin-sport"] == "C:\\ruta"


def test_crlf_line_endings_are_equivalent():
    lf = _results(EMBEDDED_TEXT_BACKUP, "system/automation-action")
    crlf = _results(EMBEDDED_TEXT_BACKUP.replace("\n", "\r\n"), "system/automation-action")
    assert crlf == lf


def test_nested_blocks_do_not_end_parent_at_first_end():
    raw = STANDALONE_HEADER + """config system ntp
    set ntpsync enable
    config ntpserver
        edit 1
            set server "ntp.example.test"
        next
    end
end
config firewall policy
    edit 1
        set name "p1"
        config sub
            set x 1
        end
        set action accept
    next
    edit 2
        set action deny
    next
end
"""
    policies = _results(raw, "firewall/policy")
    assert [(p["policyid"], p.get("name"), p["action"]) for p in policies] == [
        (1, "p1", "accept"),
        (2, None, "deny"),
    ]
    assert policies[0]["sub"] == {"x": 1}
    assert "sub" not in policies[1]

    ntp = _results(raw, "system/ntp", "GLOBAL", "global")
    assert ntp["ntpsync"] == "enable"
    assert ntp["ntpserver"] == [{"name": 1, "server": "ntp.example.test"}]


def test_vdom_container_closed_by_end_without_next_and_successive_containers():
    parser = FortiOSConfParser()

    assert parser.inspect_vdom_names(MULTI_VDOM_BACKUP) == ["root", "VD2"]
    assert parser.inspect_metadata(MULTI_VDOM_BACKUP).is_chassis_full is True
    assert parser.inspect_hostname(MULTI_VDOM_BACKUP) == "FW-GLOBAL"
    assert _results(MULTI_VDOM_BACKUP, "system/global", "GLOBAL", "global")["admintimeout"] == 10
    assert [a["name"] for a in _results(MULTI_VDOM_BACKUP, "firewall/address")] == ["a-root"]
    assert [a["name"] for a in _results(MULTI_VDOM_BACKUP, "firewall/address", vdom="VD2")] == [
        "a-vd2"
    ]
    # 7.4.12 tiene cobertura documental: el campo mapeado ausente recibe su default oficial.
    assert _results(MULTI_VDOM_BACKUP, "system/settings") == {
        "opmode": "nat",
        "firewall-session-dirty": "check-all",
    }
    assert "system/settings" not in parser.parse(
        MULTI_VDOM_BACKUP, rules=[_rule("system/settings")], target_vdom="VD2"
    ).cmdb_dump
    assert [(i["name"], i["vdom"]) for i in parser.inspect_interfaces(MULTI_VDOM_BACKUP)] == [
        ("port1", "root"),
        ("port2", "VD2"),
    ]


def test_inspection_ignores_commands_inside_embedded_text():
    parser = FortiOSConfParser()

    assert parser.inspect_hostname(EMBEDDED_TEXT_BACKUP) == "FW-SINTETICO"
    assert parser.inspect_serial_number(EMBEDDED_TEXT_BACKUP) is None
    assert parser.inspect_vdom_names(EMBEDDED_TEXT_BACKUP) == ["root"]
    assert parser.inspect_metadata(EMBEDDED_TEXT_BACKUP).is_chassis_full is False
    assert [(i["name"], i["description"]) for i in parser.inspect_interfaces(EMBEDDED_TEXT_BACKUP)] == [
        ("port1", "dos\nlineas")
    ]


VALID_PREFIX = STANDALONE_HEADER + 'config system global\n    set hostname "FW"\nend\n'
PREFIX_LINES = VALID_PREFIX.count("\n")


@pytest.mark.parametrize(
    "broken_tail, error_line",
    [
        # comillas sin cerrar en una sección no solicitada
        ('config system automation-action\n    edit "a"\n        set script "SECRETO\nshow\n', 3),
        # bloque truncado
        ("config firewall policy\n    edit 1\n        set action accept\n    next\n", 1),
        # 'end' cerrando un edit de una tabla ordinaria (sin 'next')
        ('config firewall address\n    edit "SECRETO"\n        set subnet 1\nend\n', 4),
        # 'next' sin edit abierto
        ("config system dns\n    next\nend\n", 2),
        # 'end' sobrante en el primer nivel
        ("end\n", 1),
        # 'edit' fuera de un bloque config
        ('edit "SECRETO"\nnext\n', 1),
        # comando fuera de bloque
        ("set hostname SECRETO\n", 1),
        # error de estructura posterior a un texto multilínea: se reporta la línea física
        ('config system automation-action\n    edit "a"\n        set script "x\n\ny"\n    end\n', 6),
    ],
)
def test_structural_defects_fail_explicitly_with_original_line(broken_tail, error_line):
    raw = VALID_PREFIX + broken_tail
    parser = FortiOSConfParser()

    with pytest.raises(ConfigParsingError) as excinfo:
        parser.parse(raw, rules=[_rule("system/global")], target_vdom="root")

    reason = excinfo.value.details["reason"]
    assert f"línea {PREFIX_LINES + error_line}" in reason
    assert "SECRETO" not in reason

    with pytest.raises(ConfigParsingError):
        parser.inspect_metadata(raw)


def test_vdom_end_exception_is_limited_to_top_level_vdom_container():
    raw = MULTI_VDOM_HEADER + """config global
config system vdom-property
    edit "root"
        set description "x"
end
end
"""
    with pytest.raises(ConfigParsingError):
        FortiOSConfParser().inspect_vdom_names(raw)


def test_file_without_fortios_header_is_reported_without_structural_parsing():
    inspection = HardeningAPI.inspect_backup_file("texto libre 'sin cerrar\nend\n")

    assert inspection.has_config_header is False
    assert inspection.firmware_version is None

import pytest

from app.hardening.parsers.fortios_conf_parser import FortiOSConfParser
from app.infrastructure.integrations.fortinet.provider import FortinetSyntaxProvider

HEADER = "#config-version=FGT60F-7.2.8-FW-build1639-240129:opmode=0:vdom=0:user=admin\n"


def _conf(global_settings: str = "", extra: str = "", header: str = HEADER) -> str:
    return f"{header}config system global\n{global_settings}end\n{extra}"


@pytest.mark.parametrize(
    "value, expected",
    [
        ("FGT60FTK22061709", "FGT60FTK22061709"),
        ('"fg100ftk20000000"', "FG100FTK20000000"),
        ("FGVM02TM21000000", "FGVM02TM21000000"),
        ("FGT60F", None),
        ("FW_MIRAFLORES", None),
        ("FGTABCDEFGHIJKL", None),
        (None, None),
    ],
)
def test_normalize_serial_number(value, expected):
    assert FortinetSyntaxProvider.normalize_serial_number(value) == expected


def test_header_model_is_not_mistaken_for_serial():
    assert FortiOSConfParser().inspect_serial_number(_conf('    set hostname "FW-SEDE"\n')) is None


def test_serial_from_header_comment_has_priority():
    raw = _conf(
        '    set alias "FGT60FTK22000002"\n',
        header=HEADER + "#serialno=FGT60FTK22000001\n",
    )
    assert FortiOSConfParser().inspect_serial_number(raw) == "FGT60FTK22000001"


def test_serial_from_alias_then_hostname():
    parser = FortiOSConfParser()
    alias_raw = _conf('    set alias "FGT60FTK22000003"\n    set hostname "FGT60FTK22000004"\n')
    hostname_raw = _conf('    set alias "Sede Norte"\n    set hostname "FGT60FTK22000004"\n')

    assert parser.inspect_serial_number(alias_raw) == "FGT60FTK22000003"
    assert parser.inspect_serial_number(hostname_raw) == "FGT60FTK22000004"


def test_serial_from_filename_when_content_has_none():
    raw = _conf('    set hostname "FW_MIRAFLORES"\n')
    assert (
        FortiOSConfParser().inspect_serial_number(raw, "FGT60FTK22000005_20260101_0930.conf")
        == "FGT60FTK22000005"
    )
    assert FortiOSConfParser().inspect_serial_number(raw, "FW_MIRAFLORES.conf") is None


def test_serials_of_other_fortinet_products_are_ignored():
    raw = _conf(
        '    set hostname "FW-SEDE"\n',
        extra=(
            "config log fortianalyzer setting\n"
            '    set serial "FAZ-VMTM21000000"\n'
            "end\n"
            "config system central-management\n"
            '    set serial-number "FMGVMSTM2100000"\n'
            "end\n"
        ),
    )
    assert FortiOSConfParser().inspect_serial_number(raw) is None


def test_nested_global_settings_in_multi_vdom_backup():
    raw = (
        HEADER
        + "config global\n"
        + "    config system global\n"
        + "        config sub-block\n"
        + '            set alias "FGT60FTK22000099"\n'
        + "        end\n"
        + '        set alias "FGT60FTK22000006"\n'
        + "    end\n"
        + "end\n"
    )
    assert FortiOSConfParser().inspect_serial_number(raw) == "FGT60FTK22000006"

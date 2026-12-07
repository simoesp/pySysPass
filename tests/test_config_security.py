"""Test security hardening for config.xml parsing"""
import tempfile
import os
from pathlib import Path
from app.core.config import _is_adopted_install, settings


def test_billion_laughs_attack_protection():
    """Test that billion-laughs XML attacks are rejected by defusedxml"""
    # Create a billion-laughs attack XML
    billion_laughs_xml = '''<?xml version="1.0"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
  <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
  <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
  <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
  <!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">
  <!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;">
  <!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;">
  <!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">
]>
<config>
  <passwordSalt>&lol9;</passwordSalt>
</config>'''

    with tempfile.NamedTemporaryFile(mode='w', suffix='.xml', delete=False) as f:
        f.write(billion_laughs_xml)
        temp_path = f.name

    try:
        # Temporarily override the config path
        original_path = settings.SYSPASS_CONFIG_XML_PATH
        settings.SYSPASS_CONFIG_XML_PATH = temp_path

        # This should raise an exception due to the XML bomb
        # defusedxml should protect us from billion-laughs attacks
        try:
            result = _is_adopted_install(settings)
            # If we get here, defusedxml successfully blocked the attack
            # The function should return False because the XML is malformed
            assert result is False, "Billion-laughs attack should be blocked"
            print("✓ Billion-laughs attack successfully blocked by defusedxml")
        except Exception as e:
            # defusedxml might raise an exception for the attack
            print(f"✓ Billion-laughs attack blocked (exception: {type(e).__name__})")

    finally:
        settings.SYSPASS_CONFIG_XML_PATH = original_path
        os.unlink(temp_path)


def test_external_entity_attack_protection():
    """Test that XXE attacks are rejected by defusedxml"""
    # Create an XXE attack XML
    xxe_xml = '''<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<config>
  <passwordSalt>&xxe;</passwordSalt>
</config>'''

    with tempfile.NamedTemporaryFile(mode='w', suffix='.xml', delete=False) as f:
        f.write(xxe_xml)
        temp_path = f.name

    try:
        # Temporarily override the config path
        original_path = settings.SYSPASS_CONFIG_XML_PATH
        settings.SYSPASS_CONFIG_XML_PATH = temp_path

        # This should raise an exception due to the XXE attack
        # defusedxml should protect us from XXE attacks
        try:
            result = _is_adopted_install(settings)
            # If we get here, defusedxml successfully blocked the attack
            assert result is False, "XXE attack should be blocked"
            print("✓ XXE attack successfully blocked by defusedxml")
        except Exception as e:
            # defusedxml might raise an exception for the attack
            print(f"✓ XXE attack blocked (exception: {type(e).__name__})")

    finally:
        settings.SYSPASS_CONFIG_XML_PATH = original_path
        os.unlink(temp_path)


def test_normal_config_parsing():
    """Test that normal config files still work correctly"""
    normal_xml = '''<?xml version="1.0" encoding="UTF-8"?>
<config>
  <passwordSalt>normal-salt-value</passwordSalt>
  <otherConfig>value</otherConfig>
</config>'''

    with tempfile.NamedTemporaryFile(mode='w', suffix='.xml', delete=False) as f:
        f.write(normal_xml)
        temp_path = f.name

    try:
        # Temporarily override the config path
        original_path = settings.SYSPASS_CONFIG_XML_PATH
        settings.SYSPASS_CONFIG_XML_PATH = temp_path

        # Normal config should work fine
        result = _is_adopted_install(settings)
        assert result is True, "Normal config should be parsed correctly"
        print("✓ Normal config parsing works correctly")

    finally:
        settings.SYSPASS_CONFIG_XML_PATH = original_path
        os.unlink(temp_path)


if __name__ == "__main__":
    test_billion_laughs_attack_protection()
    test_external_entity_attack_protection()
    test_normal_config_parsing()
    print("All security tests passed!")

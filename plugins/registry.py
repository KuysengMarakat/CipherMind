"""The list of plugins the search uses by default."""

# Encoding plugins
from plugins.base64_plugin import Base64Plugin
from plugins.hex_plugin import HexPlugin
from plugins.binary_plugin import BinaryPlugin
from plugins.base32_plugin import Base32Plugin
from plugins.extra_encoding_plugins import (
    Base58Plugin, Base85Plugin, OctalPlugin, DecimalPlugin,
    URLPlugin, HTMLEntityPlugin, MorsePlugin
)
from plugins.compression_plugins import (
    Base64DecompressPlugin, HexDecompressPlugin
)

# Classical cipher plugins
from plugins.atbash_plugin import AtbashPlugin
from plugins.reverse_plugin import ReversePlugin
from plugins.caesar_plugin import create_caesar_plugins
from plugins.affine_plugin import create_affine_plugins

# Automatic attack plugins
from plugins.vigenere_attack_plugin import VigenereAttackPlugin
from plugins.xor_attack_plugin import XorAttackPlugin
from plugins.xor_flag_plugin import XorFlagPlugin
from plugins.substitution_attack_plugin import SubstitutionAttackPlugin


def create_default_plugins():
    """Return a new list with one object for every default plugin."""

    plugins = [

        # Encoding
        Base64Plugin(),
        Base64DecompressPlugin(),
        HexDecompressPlugin(),
        HexPlugin(),
        BinaryPlugin(),
        Base32Plugin(),
        Base58Plugin(),
        Base85Plugin(),
        OctalPlugin(),
        DecimalPlugin(),
        URLPlugin(),
        HTMLEntityPlugin(),
        MorsePlugin(),

        # Classical ciphers
        AtbashPlugin(),
        ReversePlugin(),

        # Automatic attacks
        VigenereAttackPlugin(),
        XorFlagPlugin(),
        XorAttackPlugin(),
        SubstitutionAttackPlugin()

    ]

    # 25 Caesar shifts, then every useful Affine key pair
    plugins.extend(create_caesar_plugins())
    plugins.extend(create_affine_plugins())

    return plugins

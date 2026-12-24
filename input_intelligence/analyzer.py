from input_intelligence.input_stats import calculate_length
from input_intelligence.input_stats import calculate_frequency
from input_intelligence.input_stats import calculate_entropy

from input_intelligence.format_detector import detect_character_set
from input_intelligence.format_detector import decode_possible_formats
from input_intelligence.format_detector import validate_utf8
from input_intelligence.format_detector import detect_file_signature


# ==========================================
# Analyse Unknown Input
# ==========================================

def analyze_input(data):
    """Build a report about unknown input text: basic statistics,
    character set, and every encoding it could be decoded from."""

    report = {}

    # Basic statistics
    report["length"] = calculate_length(data)
    report["frequency"] = calculate_frequency(data)
    report["entropy"] = calculate_entropy(data)

    # Character information
    report["character_set"] = detect_character_set(data)

    # Try every supported encoding, and check what each one decodes to.
    candidates = decode_possible_formats(data)

    report["possible_encoding"] = []
    report["decoded_checks"] = {}

    for format_name in candidates:

        report["possible_encoding"].append("Possible " + format_name)

        raw_data = candidates[format_name]

        report["decoded_checks"][format_name] = {
            "utf8_valid": validate_utf8(raw_data),
            "file_signature": detect_file_signature(raw_data)
        }

    if len(report["possible_encoding"]) == 0:
        report["possible_encoding"].append("No supported encoding detected")

    return report

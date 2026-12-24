from dataclasses import dataclass, field


# @dataclass lets us create an object by passing in the fields below.
@dataclass
class CandidateResult:
    # These three fields are required.
    plugin_name: str
    confidence: float
    cost: int

    # The remaining fields have defaults. None means no value yet.
    decoded_data: bytes | None = None
    # Each result gets its own empty dictionary.
    scores: dict = field(default_factory=dict)
    explanation: str = ""
    error: str | None = None


@dataclass
class CaesarCandidate:
    shift: int
    score: float
    plaintext: str


@dataclass
class AnalysisResult:
    character_count: int
    letter_count: int
    index_of_coincidence: float
    # Each report starts with its own lists.
    top_letters: list = field(default_factory=list)
    candidates: list = field(default_factory=list)

    def to_dict(self):
        # Copy the details of this report into a dictionary.
        report = {}
        report["character_count"] = self.character_count
        report["letter_count"] = self.letter_count
        report["index_of_coincidence"] = self.index_of_coincidence
        report["top_letters"] = self.top_letters

        # JSON needs a dictionary for each candidate object.
        report["candidates"] = []
        for candidate in self.candidates:
            row = {}
            row["shift"] = candidate.shift
            row["score"] = candidate.score
            row["plaintext"] = candidate.plaintext
            report["candidates"].append(row)

        return report

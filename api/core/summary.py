class Summary:
    def __init__(self, passed=0, failed=0, warning=0, manual=0):
        self.passed = passed
        self.failed = failed
        self.warning = warning
        self.manual = manual

    def add(self, category: str, amount: int = 1):
        """
        Increments a specific category by a given amount (defaults to 1).
        Example: summary.add('passed', 5)
        """
        category = category.lower()
        if category == "pass":
            category = "passed"
        if category == "fail":
            category = "failed"
        if hasattr(self, category) and category != "total":
            current_val = getattr(self, category)
            setattr(self, category, current_val + amount)
        else:
            raise ValueError(f"Invalid category: '{category}'.")

    @property
    def total(self):
        """Calculates total on the fly."""
        return self.passed + self.failed + self.warning + self.manual

    def to_dict(self):
        """Returns the data structure as a standard Python dictionary."""
        return {
            "passed": self.passed,
            "failed": self.failed,
            "warning": self.warning,
            "manual": self.manual,
            "total": self.total,
        }

    def __repr__(self):
        return str(self.to_dict())

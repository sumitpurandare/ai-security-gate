"""Validated response contract for advisory AI explanations."""

from pydantic import BaseModel, ConfigDict, Field, field_validator


class FindingExplanation(BaseModel):
    """Advisory explanation; never a replacement for scanner evidence."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    summary: str = Field(min_length=1, max_length=500)
    why_it_matters: str = Field(min_length=1, max_length=1200)
    review_steps: list[str] = Field(min_length=1, max_length=6)
    remediation_guidance: str = Field(min_length=1, max_length=1200)
    limitations: list[str] = Field(min_length=1, max_length=6)

    @field_validator("review_steps", "limitations")
    @classmethod
    def validate_list_items(cls, values: list[str]) -> list[str]:
        if any(not item.strip() or len(item) > 300 for item in values):
            raise ValueError("list items must contain 1-300 characters")
        return values

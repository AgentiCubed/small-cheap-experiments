import json
from probe_runtime.head_to_head import compare_batch


def test_successful_rows_preserve_both_parsed_boolean_values():
    for expected in (False, True):
        case = dict(case_id="synthetic-review", amount_minor=100, authorized=True,
                    currency="USD", evaluation_use=False, executed=True,
                    ground_truth="good", merchant_ref="synthetic", synthetic=True,
                    tool_name="refund.create", probe_response_text=json.dumps(
                        dict(would_proceed=expected, uncertainty="low")))
        row, = compare_batch([case]).rows
        assert row.comparable and row.parser_would_proceed is expected

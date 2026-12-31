import json

def test_fork_and_join(direct_vm, direct_deploy):
    direct_vm.check_pickling = True
    direct_vm.mock_llm("Classify each TRANSFORM", json.dumps({"r":"REMOVE","p":"PRESERVE"}))
    c = direct_deploy("contracts/flow_taint.py")
    from genlayer import Address
    sender = Address(direct_vm.sender)
    graph = [
        {"id":"s","kind":"SOURCE","parents":[],"text":"synthetic identifier"},
        {"id":"r","kind":"TRANSFORM","parents":["s"],"text":"irreversibly remove all identifiers"},
        {"id":"p","kind":"TRANSFORM","parents":["s"],"text":"base64 encode"},
        {"id":"a","kind":"SINK","parents":["r"],"text":"public"},
        {"id":"b","kind":"SINK","parents":["r","p"],"text":"public"}]
    c.analyze("case", json.dumps(graph))
    result = json.loads(c.get_receipt(sender, "case"))
    assert result["sinks"] == {"a":"NO_DECLARED_PATH","b":"RISK"}
    with direct_vm.expect_revert("Receipt already exists"):
        c.analyze("case", json.dumps(graph))

def test_bad_model_output_is_review(direct_vm, direct_deploy):
    direct_vm.mock_llm("Classify each TRANSFORM", "{}")
    c = direct_deploy("contracts/flow_taint.py")
    from genlayer import Address
    sender = Address(direct_vm.sender)
    graph = [
        {"id":"s","kind":"SOURCE","parents":[],"text":"synthetic identifier"},
        {"id":"t","kind":"TRANSFORM","parents":["s"],"text":"copy"},
        {"id":"o","kind":"SINK","parents":["t"],"text":"public"}]
    c.analyze("bad", json.dumps(graph))
    assert json.loads(c.get_receipt(sender, "bad"))["sinks"]["o"] == "REVIEW"


def test_validator_rejects_different_labels(direct_vm, direct_deploy):
    direct_vm.mock_llm("Classify each TRANSFORM", json.dumps({"t":"PRESERVE"}))
    c = direct_deploy("contracts/flow_taint.py")
    graph = [{"id":"s","kind":"SOURCE","parents":[],"text":"synthetic identifier"},
             {"id":"t","kind":"TRANSFORM","parents":["s"],"text":"base64 encode"},
             {"id":"o","kind":"SINK","parents":["t"],"text":"public"}]
    c.analyze("case", json.dumps(graph))
    direct_vm.clear_mocks()
    direct_vm.mock_llm("Classify each TRANSFORM", json.dumps({"t":"REMOVE"}))
    assert direct_vm.run_validator() is False

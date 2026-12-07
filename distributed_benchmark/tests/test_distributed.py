"""Compact regression tests for the research harness."""
import pytest
from distributed_benchmark.benchmark import scenario_one, METHODS

@pytest.mark.parametrize('method',METHODS)
@pytest.mark.parametrize('scenario,expected', [('legitimate',1),('replay',0),('revoked',0),('wrong_job',0),('publication_revocation',0)])
def test_acceptance(tmp_path,method,scenario,expected):
    row=scenario_one(method,scenario,tmp_path,42,0)
    assert row['accepted']==expected

@pytest.mark.parametrize('method',METHODS)
def test_concurrent_cross_process_single_use(tmp_path,method):
    row=scenario_one(method,'concurrent_replay',tmp_path,42,0)
    assert row['success_count']==1 and row['attempts']==8

@pytest.mark.parametrize('method,expected', [('B4',0),('JWT',1),('MacaroonStyle',1),('Verify Before Unlearn',1)])
def test_offline_token_signature(tmp_path,method,expected):
    row=scenario_one(method,'issuer_down',tmp_path,42,0)
    assert row['offline_verify']==expected

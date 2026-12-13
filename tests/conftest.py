import pytest

from sentinelgraph.eval.harness import run_pipeline


@pytest.fixture(scope="session")
def demo():
    return run_pipeline(seed=7)

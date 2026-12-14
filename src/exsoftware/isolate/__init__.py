def __getattr__(name):
    if name == "IsolatedAnalyzerRunner":
        from .runner import IsolatedAnalyzerRunner
        return IsolatedAnalyzerRunner
    raise AttributeError(name)

__all__ = ["IsolatedAnalyzerRunner"]

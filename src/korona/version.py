from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("korona")
except PackageNotFoundError:
    __version__ = "0.1.0rc1"

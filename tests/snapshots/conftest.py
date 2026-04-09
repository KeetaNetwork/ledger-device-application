from ragger.conftest import configuration

configuration.OPTIONAL.APP_NAME = "Keeta"

pytest_plugins = ("ragger.conftest.base_conftest",)

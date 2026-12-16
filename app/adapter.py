"""Entry point called by the VCF Operations collector."""
import sys
from typing import List

import aria.ops.adapter_logging as logging
from aria.ops.adapter_instance import AdapterInstance
from aria.ops.definition.adapter_definition import AdapterDefinition
from aria.ops.result import CollectResult
from aria.ops.result import EndpointResult
from aria.ops.result import TestResult
from aria.ops.timer import Timer
from collector import build_ssp_client
from collector import run_collection
from constants import HIT_NSX
from constants import RULE_RESOURCE
from definition import build_definition
from http_client import ApiClient
from http_client import ApiError
from http_client import tls_config_from_adapter
from nsx_client import NsxClient
from settings import ConfigurationError
from settings import Settings

logger = logging.getLogger(__name__)


def get_adapter_definition() -> AdapterDefinition:
    with Timer(logger, "Get Adapter Definition"):
        return build_definition()


def _friendly(error: ApiError, target: str) -> str:
    if error.status == 401:
        return f"{target} rejected the username or password."
    if error.status == 403:
        return f"{target} refused access. Check the account role."
    if error.status == 0:
        return f"Could not reach {target}: {error.message}"
    return f"{target} returned an error: {error.summary()}"


def test(adapter_instance: AdapterInstance) -> TestResult:
    with Timer(logger, "Test"):
        result = TestResult()
        try:
            settings = Settings.from_adapter_instance(adapter_instance)
            tls = tls_config_from_adapter(
                adapter_instance, settings.validate_certificates
            )
            ssp = build_ssp_client(settings, tls)
            try:
                ssp.platform_status()
            except ApiError as error:
                result.with_error(_friendly(error, "SSP"))
                return result

            if settings.hit_source != HIT_NSX:
                try:
                    ssp.metric_key_info(RULE_RESOURCE)
                except ApiError as error:
                    if not settings.nsx_enabled:
                        result.with_error(_friendly(error, "The SSP Metrics API"))
                        return result
                    logger.warning("SSP Metrics API check failed: %s", error)

            for manager in settings.nsx_managers:
                nsx = NsxClient(
                    ApiClient(
                        f"https://{manager}",
                        settings.nsx_username or "",
                        settings.nsx_password or "",
                        tls,
                        timeout=settings.http_timeout,
                    )
                )
                try:
                    nsx.domains()
                except ApiError as error:
                    result.with_error(_friendly(error, f"NSX Manager {manager}"))
                    return result
        except ConfigurationError as error:
            result.with_error(str(error))
        except Exception as error:
            logger.exception("Test connection failed")
            result.with_error(f"Unexpected error: {error}")
        return result


def get_endpoints(adapter_instance: AdapterInstance) -> EndpointResult:
    """Lists HTTPS endpoints so VCF Operations can prompt to accept certificates."""
    with Timer(logger, "Get Endpoints"):
        result = EndpointResult()
        try:
            settings = Settings.from_adapter_instance(adapter_instance)
        except ConfigurationError as error:
            logger.warning("Cannot list endpoints: %s", error)
            return result
        result.with_endpoint(f"https://{settings.ssp_host}:{settings.ssp_port}")
        for manager in settings.nsx_managers:
            result.with_endpoint(f"https://{manager}")
        return result


def collect(adapter_instance: AdapterInstance) -> CollectResult:
    with Timer(logger, "Collection"):
        try:
            return run_collection(adapter_instance)
        except ConfigurationError as error:
            result = CollectResult()
            result.with_error(str(error))
            return result
        except Exception as error:
            logger.exception("Collection failed")
            result = CollectResult()
            result.with_error(f"Unexpected error: {error}")
            return result


def main(argv: List[str]) -> None:
    logging.setup_logging("adapter.log")
    logging.rotate()
    logger.info(f"Running adapter code with arguments: {argv}")
    if len(argv) != 3:
        # `inputfile` and `outputfile` are always appended by the server.
        logger.error("Arguments must be <method> <inputfile> <outputfile>")
        sys.exit(1)

    method = argv[0]
    try:
        if method == "test":
            test(AdapterInstance.from_input()).send_results()
        elif method == "endpoint_urls":
            get_endpoints(AdapterInstance.from_input()).send_results()
        elif method == "collect":
            collect(AdapterInstance.from_input()).send_results()
        elif method == "adapter_definition":
            get_adapter_definition().send_results()
        else:
            logger.error(f"Command {method} not found")
            sys.exit(1)
    finally:
        logger.info(Timer.graph())
        sys.exit(0)


if __name__ == "__main__":
    main(sys.argv[1:])

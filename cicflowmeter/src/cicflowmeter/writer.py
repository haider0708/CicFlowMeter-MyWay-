import csv
from typing import Callable, Protocol

import requests
from .utils import get_logger


class OutputWriter(Protocol):
    def write(self, data: dict) -> None:
        raise NotImplementedError


class CSVWriter(OutputWriter):
    def __init__(self, output_file) -> None:
        self.file = open(output_file, "w")
        self.line = 0
        self.writer = csv.writer(self.file)

    def write(self, data: dict) -> None:
        if self.line == 0:
            self.writer.writerow(data.keys())

        self.writer.writerow(data.values())
        self.file.flush()
        self.line += 1

    def __del__(self):
        self.file.close()


class HttpWriter(OutputWriter):
    def __init__(self, output_url) -> None:
        self.url = output_url
        self.session = requests.Session()
        self.logger = get_logger(False)

    def write(self, data):
        try:
            resp = self.session.post(self.url, json=data, timeout=5)
            resp.raise_for_status()  # raise if not 2xx
        except Exception:
            self.logger.exception("HTTPWriter failed posting flow")

    def __del__(self):
        self.session.close()


# -------- Prediction API integration --------

def map_to_prediction_api_schema(data: dict) -> dict:
    """Map internal cicflowmeter names to the prediction API's expected schema.

    Any missing keys default to 0 to keep payload stable.
    """
    # Mapping of API field -> cicflowmeter field
    m: dict[str, str] = {
        "destination_port": "dst_port",
        "flow_duration": "flow_duration",
        "total_fwd_packets": "tot_fwd_pkts",
        "total_length_fwd_packets": "totlen_fwd_pkts",
        "fwd_packet_length_max": "fwd_pkt_len_max",
        "fwd_packet_length_min": "fwd_pkt_len_min",
        "fwd_packet_length_mean": "fwd_pkt_len_mean",
        "fwd_packet_length_std": "fwd_pkt_len_std",
        "bwd_packet_length_max": "bwd_pkt_len_max",
        "bwd_packet_length_min": "bwd_pkt_len_min",
        "bwd_packet_length_mean": "bwd_pkt_len_mean",
        "bwd_packet_length_std": "bwd_pkt_len_std",
        "flow_bytes_per_s": "flow_byts_s",
        "flow_packets_per_s": "flow_pkts_s",
        "flow_iat_mean": "flow_iat_mean",
        "flow_iat_std": "flow_iat_std",
        "flow_iat_max": "flow_iat_max",
        "flow_iat_min": "flow_iat_min",
        "fwd_iat_total": "fwd_iat_tot",
        "fwd_iat_mean": "fwd_iat_mean",
        "fwd_iat_std": "fwd_iat_std",
        "fwd_iat_max": "fwd_iat_max",
        "fwd_iat_min": "fwd_iat_min",
        "bwd_iat_total": "bwd_iat_tot",
        "bwd_iat_mean": "bwd_iat_mean",
        "bwd_iat_std": "bwd_iat_std",
        "bwd_iat_max": "bwd_iat_max",
        "bwd_iat_min": "bwd_iat_min",
        "fwd_header_length": "fwd_header_len",
        "bwd_header_length": "bwd_header_len",
        "fwd_packets_per_s": "fwd_pkts_s",
        "bwd_packets_per_s": "bwd_pkts_s",
        "min_packet_length": "pkt_len_min",
        "max_packet_length": "pkt_len_max",
        "packet_length_mean": "pkt_len_mean",
        "packet_length_std": "pkt_len_std",
        "packet_length_variance": "pkt_len_var",
        "fin_flag_count": "fin_flag_cnt",
        "psh_flag_count": "psh_flag_cnt",
        "ack_flag_count": "ack_flag_cnt",
        "average_packet_size": "pkt_size_avg",
        "subflow_fwd_bytes": "subflow_fwd_byts",
        "init_win_bytes_forward": "init_fwd_win_byts",
        "init_win_bytes_backward": "init_bwd_win_byts",
        "act_data_pkt_fwd": "fwd_act_data_pkts",
        "min_seg_size_forward": "fwd_seg_size_min",
        "active_mean": "active_mean",
        "active_max": "active_max",
        "active_min": "active_min",
        "idle_mean": "idle_mean",
        "idle_max": "idle_max",
        "idle_min": "idle_min",
    }

    return {api_key: data.get(src_key, 0) for api_key, src_key in m.items()}


def api_required_internal_fields() -> list[str]:
    """Return the list of cicflowmeter internal field names required for API payload.

    This allows upstream code to filter feature computation to just what's needed.
    """
    m = {
        "destination_port": "dst_port",
        "flow_duration": "flow_duration",
        "total_fwd_packets": "tot_fwd_pkts",
        "total_length_fwd_packets": "totlen_fwd_pkts",
        "fwd_packet_length_max": "fwd_pkt_len_max",
        "fwd_packet_length_min": "fwd_pkt_len_min",
        "fwd_packet_length_mean": "fwd_pkt_len_mean",
        "fwd_packet_length_std": "fwd_pkt_len_std",
        "bwd_packet_length_max": "bwd_pkt_len_max",
        "bwd_packet_length_min": "bwd_pkt_len_min",
        "bwd_packet_length_mean": "bwd_pkt_len_mean",
        "bwd_packet_length_std": "bwd_pkt_len_std",
        "flow_bytes_per_s": "flow_byts_s",
        "flow_packets_per_s": "flow_pkts_s",
        "flow_iat_mean": "flow_iat_mean",
        "flow_iat_std": "flow_iat_std",
        "flow_iat_max": "flow_iat_max",
        "flow_iat_min": "flow_iat_min",
        "fwd_iat_total": "fwd_iat_tot",
        "fwd_iat_mean": "fwd_iat_mean",
        "fwd_iat_std": "fwd_iat_std",
        "fwd_iat_max": "fwd_iat_max",
        "fwd_iat_min": "fwd_iat_min",
        "bwd_iat_total": "bwd_iat_tot",
        "bwd_iat_mean": "bwd_iat_mean",
        "bwd_iat_std": "bwd_iat_std",
        "bwd_iat_max": "bwd_iat_max",
        "bwd_iat_min": "bwd_iat_min",
        "fwd_header_length": "fwd_header_len",
        "bwd_header_length": "bwd_header_len",
        "fwd_packets_per_s": "fwd_pkts_s",
        "bwd_packets_per_s": "bwd_pkts_s",
        "min_packet_length": "pkt_len_min",
        "max_packet_length": "pkt_len_max",
        "packet_length_mean": "pkt_len_mean",
        "packet_length_std": "pkt_len_std",
        "packet_length_variance": "pkt_len_var",
        "fin_flag_count": "fin_flag_cnt",
        "psh_flag_count": "psh_flag_cnt",
        "ack_flag_count": "ack_flag_cnt",
        "average_packet_size": "pkt_size_avg",
        "subflow_fwd_bytes": "subflow_fwd_byts",
        "init_win_bytes_forward": "init_fwd_win_byts",
        "init_win_bytes_backward": "init_bwd_win_byts",
        "act_data_pkt_fwd": "fwd_act_data_pkts",
        "min_seg_size_forward": "fwd_seg_size_min",
        "active_mean": "active_mean",
        "active_max": "active_max",
        "active_min": "active_min",
        "idle_mean": "idle_mean",
        "idle_max": "idle_max",
        "idle_min": "idle_min",
    }
    # Return unique internal field names
    return sorted(set(m.values()))


class ApiWriter(HttpWriter):
    """Writer that maps flow dict to the prediction API schema then POSTs JSON."""

    def __init__(self, output_url: str, mapper: Callable[[dict], dict] | None = None):
        super().__init__(output_url)
        self._mapper = mapper or map_to_prediction_api_schema

    def write(self, data: dict) -> None:
        payload = self._mapper(data)
        super().write(payload)


def output_writer_factory(output_mode, output) -> OutputWriter:
    match output_mode:
        case "api":
            return ApiWriter(output)
        case "url":
            return HttpWriter(output)
        case "csv":
            return CSVWriter(output)
        case _:
            raise RuntimeError("no output_mode provided")

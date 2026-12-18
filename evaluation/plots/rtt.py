import requests

API_URL = "https://www.cloudping.co/api/latencies"


def fetch_rtt(percentile="p_98", timeframe="1Y"):
    response = requests.get(API_URL,
                            params={"percentile": percentile,
                                    "timeframe": timeframe},
                            timeout=30)
    response.raise_for_status()
    return response.json()


def filter_locations(data, locations):
    filtered = {"metadata": data["metadata"], "data": {}}
    for src, destinations in data["data"].items():
        if src not in locations:
            continue
        for dst, latency in destinations.items():
            if dst in locations:
                filtered["data"].setdefault(src, {})[dst] = latency
    return filtered


def merge_bounds(lower, upper):
    merged = {"metadata": dict(lower["metadata"]), "data": {}}
    merged["metadata"]["percentile"] = [lower["metadata"]["percentile"],
                                        upper["metadata"]["percentile"]]
    for src, destinations in lower["data"].items():
        merged["data"][src] = {dst: (latency, upper["data"][src][dst])
                               for dst, latency in destinations.items()}
    return merged


def distributions(lower_percentile, upper_percentile, locations):
    lower = filter_locations(fetch_rtt(percentile=lower_percentile), locations)
    upper = filter_locations(fetch_rtt(percentile=upper_percentile), locations)
    return merge_bounds(lower, upper)

"""Coordinates (latitude, longitude) of the city each commercial AWS region is
named after, used to place the honeypot on the console world map.

Values are rounded city centres, good enough for a 2.5 degree dot map; they are
not data centre locations. GovCloud, China and sovereign partitions are left
out because the honeypot only deploys to commercial regions.
"""

from typing import Dict, Tuple

COORDS: Dict[str, Tuple[float, float]] = {
    # North America
    "us-east-1": (39.04, -77.49),       # N. Virginia (Ashburn)
    "us-east-2": (39.96, -83.00),       # Ohio (Columbus)
    "us-west-1": (37.77, -122.42),      # N. California (San Francisco)
    "us-west-2": (45.84, -119.70),      # Oregon (Boardman)
    "ca-central-1": (45.50, -73.57),    # Canada (Montreal)
    "ca-west-1": (51.05, -114.07),      # Canada West (Calgary)
    "mx-central-1": (20.59, -100.39),   # Mexico (Queretaro)
    # South America
    "sa-east-1": (-23.55, -46.63),      # Sao Paulo
    # Europe
    "eu-central-1": (50.11, 8.68),      # Frankfurt
    "eu-central-2": (47.38, 8.54),      # Zurich
    "eu-west-1": (53.35, -6.26),        # Ireland (Dublin)
    "eu-west-2": (51.51, -0.13),        # London
    "eu-west-3": (48.86, 2.35),         # Paris
    "eu-south-1": (45.46, 9.19),        # Milan
    "eu-south-2": (41.65, -0.88),       # Spain (Zaragoza)
    "eu-north-1": (59.33, 18.07),       # Stockholm
    # Middle East and Africa
    "il-central-1": (32.09, 34.78),     # Tel Aviv
    "me-south-1": (26.07, 50.56),       # Bahrain
    "me-central-1": (25.20, 55.27),     # UAE (Dubai)
    "af-south-1": (-33.92, 18.42),      # Cape Town
    # Asia Pacific
    "ap-east-1": (22.32, 114.17),       # Hong Kong
    "ap-east-2": (25.03, 121.57),       # Taipei
    "ap-south-1": (19.08, 72.88),       # Mumbai
    "ap-south-2": (17.39, 78.49),       # Hyderabad
    "ap-southeast-1": (1.35, 103.82),   # Singapore
    "ap-southeast-2": (-33.87, 151.21), # Sydney
    "ap-southeast-3": (-6.21, 106.85),  # Jakarta
    "ap-southeast-4": (-37.81, 144.96), # Melbourne
    "ap-southeast-5": (3.14, 101.69),   # Malaysia (Kuala Lumpur)
    "ap-southeast-6": (-36.85, 174.76), # New Zealand (Auckland)
    "ap-southeast-7": (13.76, 100.50),  # Thailand (Bangkok)
    "ap-northeast-1": (35.68, 139.69),  # Tokyo
    "ap-northeast-2": (37.57, 126.98),  # Seoul
    "ap-northeast-3": (34.69, 135.50),  # Osaka
}

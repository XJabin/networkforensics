from setuptools import setup, find_packages

setup(
    name="network_forensics",
    version="0.1",
    packages=find_packages(),
    install_requires=[
        'streamlit>=1.28.0',
        'scapy>=2.5.0',
        'tensorflow>=2.13.0'
    ],
)
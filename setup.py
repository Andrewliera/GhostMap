from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="ghostmap",
    version="0.1.0",
    author="Andrew Gonzaga",
    author_email="andrew.lira.gonzaga@gmail.com",
    description="Behavioral web reconnaissance tool for authorized bug bounty research",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/Andrewliera/GhostMap",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
    python_requires=">=3.10",
    install_requires=[
        "playwright>=1.40.0",
        "pyyaml>=6.0",
        "requests>=2.31.0",
        "beautifulsoup4>=4.12.0",
    ],
    entry_points={
        "console_scripts": [
            "ghostmap=cli:run",
        ],
    },
)

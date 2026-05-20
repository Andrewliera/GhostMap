from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="ghostmap",
    version="0.1.0",
    author="Andrew Gonzaga",
    author_email="andrew.lira.gonzaga@gmail.com",
    description="Behavioral web attack surface mapper - see how attackers reach your data",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/yourusername/ghostmap",  # to be included when i feel like adding it to github
    packages=find_packages(),
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
    python_requires=">=3.8",
    install_requires=[
        "playwright>=1.40.0",
    ],
    entry_points={
        "console_scripts": [
            "ghostmap=cli:run",
        ],
    },
)

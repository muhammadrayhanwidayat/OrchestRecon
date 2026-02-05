from setuptools import setup, find_packages

setup(
    name='OrchestRecon',
    version='2.0.0',
    description='Automated Bug Bounty Reconnaissance Pipeline',
    author='leosycthe',
    py_modules=['main'],
    packages=['modules'],
    install_requires=[
        'colorama',
        'requests',
        'python-telegram-bot'
    ],
    entry_points={
        'console_scripts': [
            'OrchestRecon=main:main',
        ],
    },
)

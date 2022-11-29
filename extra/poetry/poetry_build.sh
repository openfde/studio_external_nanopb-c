#!/bin/bash

<<<<<<< HEAD   (cd9c9a Convert protoc-gen-nanopb to python 3)
rm -rf nanopb
mkdir nanopb
cp -pr ../../generator nanopb/
touch nanopb/__init__.py nanopb/generator/__init__.py
cp -pr ../../README.md .
=======
set -ex

rm -rf build
mkdir build
mkdir -p dist

(cd "$(git rev-parse --show-toplevel)"; git archive HEAD) > build/tmp.tar
cd build
ln -s ../dist .

mkdir nanopb
tar xf tmp.tar README.md generator
mv generator nanopb/
touch nanopb/__init__.py nanopb/generator/__init__.py
make -C nanopb/generator/proto
cp ../pyproject.toml .
>>>>>>> BRANCH (afc499 Publishing nanopb-0.4.6)
sed -i -e 's/\(version =.*\)-dev.*/\1-dev'$(git rev-list HEAD --count)'"/' pyproject.toml
poetry build

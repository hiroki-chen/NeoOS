# Copyright (c) 2022 Haobin Chen
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

# Compatibility entry points. The dependency graph and commands live in xtask.
# make exports command-line variables (WORK_DIR, FILE_SYSTEM, DEBUG, etc.).
.PHONY: all kernel efi check run debug test_run clippy clean clean_app sample_program hard_disk

all: kernel
kernel:
	@cargo xtask build
efi check run debug clippy clean:
	@cargo xtask $@
sample_program:
	@cargo xtask samples
hard_disk:
	@cargo xtask image
test_run:
	@cargo xtask test-run
clean_app:
	@cargo xtask clean-app

#!/usr/bin/env ruby


require_relative "../client/client_fixture"

ClientFixture.run(ARGV[0], ARGV[1], ARGV[2]) if $PROGRAM_NAME == __FILE__

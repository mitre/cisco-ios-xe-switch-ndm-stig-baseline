# frozen_string_literal: true

require 'inspec-cisco-ios-resources/resources/cisco_ios_running_config'

# Use MITRE's resources for configuration and identity. Only the additional read-only
# commands here collect operational evidence that those resources do not expose.
class NdmEvidence < Inspec.resource(1)
  name 'ndm_evidence'
  supports platform: 'cisco_ios'
  supports platform: 'cisco_ios_xe'

  COMMANDS = ['show crypto pki certificates', 'show inventory', 'show ip ssh', 'show running-config all', 'show snmp user'].freeze
  CLI_ERROR = /^\s*%\s*(?:invalid|incomplete|ambiguous|unknown|unrecognized|error|failed|unauthorized|authorization|permission|access denied)/i
  CONFIG_HEADER = /^Building configuration\.\.\.[ \t]*$|^Current configuration\s*:\s*\d+ bytes/

  # Train may prefix every command with the SSH banner. Give MITRE's parser only the configuration body.
  class FramedConfig < ::CiscoIosRunningConfig
    attr_reader :raw

    def initialize(body)
      super()
      @raw = body
    end
  end

  def config
    @config ||= begin
      resource = inspec.cisco_ios_running_config
      raw = resource.raw.gsub("\r\n", "\n")
      start = raw.index(CONFIG_HEADER) || 0
      body = raw[start..]
      verify_config!(body, 'show running-config')
      @preamble = raw[0...start].strip
      @preamble.empty? ? resource : FramedConfig.new(body)
    end
  rescue StandardError
    raise 'Could not read a complete IOS running configuration.', cause: nil
  end

  def device
    @device ||= begin
      resource = inspec.cisco_ios
      raise 'Missing software release' if resource.version.to_s.empty?

      resource
    end
  rescue StandardError
    raise 'Could not read the IOS software identity.', cause: nil
  end

  def manual_review(reason)
    # CINC 7's JSON reporter reads the example description for a runtime skip.
    example = RSpec.current_example
    example.metadata[:description] = reason
    example.example_group_instance.skip(reason)
  end

  def show(command)
    raise ArgumentError, 'Unsupported read-only evidence command' unless COMMANDS.include?(command)

    result = inspec.backend.run_command(command)
    raise 'Command failed' unless result.exit_status == 0

    output = result.stdout.to_s.gsub("\r\n", "\n").strip
    config unless defined?(@preamble)
    if !@preamble.empty? && (output == @preamble || output.start_with?("#{@preamble}\n"))
      output = output.delete_prefix(@preamble).strip
    end
    return '' if command == 'show snmp user' && output.match?(/\A%\s*SNMP agent not enabled\.?\z/i)
    return '' if command == 'show crypto pki certificates' && output.match?(/\A%\s*No (?:PKI )?certificates?(?: (?:found|configured|installed|available))?\.?\z/i)
    raise 'CLI diagnostic or paged output' if output.match?(CLI_ERROR) || output.include?('--More--')
    raise 'Unrecognized diagnostic' if command != 'show running-config all' && output.match?(/^\s*%/)

    verify_config!(output, command) if command == 'show running-config all'
    output
  rescue StandardError
    raise "Could not collect #{COMMANDS.include?(command) ? command : 'requested operational evidence'}.", cause: nil
  end

  private

  def verify_config!(raw, command)
    start = raw.lstrip
    return if (start.match?(/\A(?:Building configuration\.\.\.|Current configuration\s*:|version \S+)/)) &&
              raw.match?(/^version \S+/) && raw.rstrip.match?(/(?:\A|\n)end\z/) && !raw.include?('--More--')

    raise "Incomplete response to #{command}"
  end
end

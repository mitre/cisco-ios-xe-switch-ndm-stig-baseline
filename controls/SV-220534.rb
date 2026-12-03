# frozen_string_literal: true

control 'SV-220534' do
  title 'The Cisco switch must be configured to prohibit the use of all unnecessary and nonsecure functions and services.'
  desc 'Network devices are capable of providing a wide variety of functions and services. Some of the functions and services provided by default may not be necessary to support essential organizational operations. Additionally, it is sometimes convenient to provide multiple services from a single component (e.g., email and web services); however, doing so increases risk over limiting the services provided by any one component.

To support the requirements and principles of least functionality, the network device must support the organizational requirements providing only essential capabilities and limiting the use of ports, protocols, and/or services to only those required, authorized, and approved. Some network devices have capabilities enabled by default; if these capabilities are not necessary, they must be disabled. If a particular capability is used, then it must be documented and approved.'
  desc 'check', "Verify that the switch does not have any unnecessary or nonsecure ports, protocols, and services enabled. For example, the following commands should not be in the configuration:

boot network
ip boot server
ip bootp server
ip dns server
ip identd
ip finger
ip http server
ip rcmd rcp-enable
ip rcmd rsh-enable
service config
service finger
service tcp-small-servers
service udp-small-servers
service pad
service call-home

Note: Certain legacy devices may require 'service call-home' be enabled to support Smart Licensing as they do not support the newer smart transport configuration. Those devices do not incur a finding for having call-home enabled for Smart Licensing.

If any unnecessary or nonsecure ports, protocols, or services are enabled, this is a finding."
  desc 'fix', 'Disable the following services if enabled as shown in the example below:

SW2(config)#no boot network
SW2(config)#no ip boot server
SW2(config)#no ip bootp server
SW2(config)#no ip dns server
SW2(config)#no ip identd
SW2(config)#no ip finger
SW2(config)#no ip http server
SW2(config)#no ip rcmd rcp-enable
SW2(config)#no ip rcmd rsh-enable
SW2(config)#no service config
SW2(config)#no service finger
SW2(config)#no service tcp-small-servers
SW2(config)#no service udp-small-servers
SW2(config)#no service pad
SW2(config)#no service call-home
SW2(config)#end'
  impact 0.7
  tag check_id: 'C-22249r1007816_chk'
  tag severity: 'high'
  tag gid: 'V-220534'
  tag rid: 'SV-220534r1043177_rule'
  tag stig_id: 'CISC-ND-000470'
  tag gtitle: 'SRG-APP-000142-NDM-000245'
  tag fix_id: 'F-22238r892402_fix'
  tag 'documentable'
  tag legacy: ['SV-110523', 'V-101419']
  tag cci: ['CCI-000382']
  tag nist: ['CM-7 b']

  evidence = ndm_evidence
  policy = input('site_service_policy')
  exemption = input('legacy_call_home_exception')
  prohibited = [
    'boot network', 'ip boot server', 'ip bootp server', 'ip dns server', 'ip identd', 'ip finger',
    'ip http server', 'ip rcmd rcp-enable', 'ip rcmd rsh-enable', 'service config', 'service finger',
    'service tcp-small-servers', 'service udp-small-servers', 'service pad'
  ]

  describe 'Enabled management functions and services' do
    it 'should disable prohibited and site-unnecessary services and document any legacy licensing exception' do
      config = evidence.config
      site_commands = policy.fetch('prohibited_commands', [])
      valid_list = site_commands.is_a?(Array) && site_commands.all? { |command| command.is_a?(String) && !command.strip.empty? }
      raise ArgumentError, 'site_service_policy.prohibited_commands must contain nonempty IOS command prefixes.' unless valid_list

      forbidden = (prohibited + site_commands).uniq.to_h do |command|
        [command, prohibited.include?(command) ? command : 'site-prohibited service']
      end
      explicit = forbidden.filter_map { |command, label| label if config.section(command) }.uniq
      expect(explicit).to be_empty, "Explicitly enabled prohibited services include #{explicit.join(', ')}."
      insecure = NdmAccess.insecure_vty_transports(config.sections(/^line vty /))
      expect(insecure).to be_empty, insecure.join('. ')
      effective = InspecPlugins::CiscoIosResources::RunningConfigParser.parse(evidence.show('show running-config all'))
      enabled = forbidden.filter_map { |command, label| label if effective.find(command) }.uniq
      expect(enabled).to be_empty, "Effective prohibited services include #{enabled.join(', ')}."
      insecure = NdmAccess.insecure_vty_transports(effective.find_all(/^line vty /))
      expect(insecure).to be_empty, insecure.join('. ')

      if effective.include?('service call-home')
        transport = effective.value_of('license smart transport')
        expect(transport.nil? || transport == 'callhome').to be(true), 'Call-home is enabled while another Smart Licensing transport is selected.'
        evidence.manual_review 'Supply platform-specific evidence of a legacy Smart Licensing requirement and actual call-home use.' if exemption.empty?
        model, release = NdmCrypto.device_identity(evidence)
        matches_device = exemption['model'] == model && exemption['release'] == release
        expect(matches_device).to be(true), 'The licensing exception does not identify this device model and release.'
        documented = %w[legacy_requirement_reference licensing_use_reference].all? { |key| !exemption[key].to_s.strip.empty? }
        expect(documented).to be(true), 'The licensing exception needs evidence for the legacy requirement and actual use.'
      end

      reviewed = policy.key?('prohibited_commands') && !policy['reference'].to_s.strip.empty?
      evidence.manual_review 'Supply site_service_policy with the approved service review reference and additional prohibited command prefixes.' unless reviewed
    end
  end
end

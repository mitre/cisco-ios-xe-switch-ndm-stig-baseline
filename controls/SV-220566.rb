# frozen_string_literal: true

control 'SV-220566' do
  title 'The Cisco switch must be configured to support organizational requirements to conduct backups of the configuration when changes occur.'
  desc 'System-level information includes default and customized settings and security attributes, including ACLs that relate to the network device configuration, as well as software required for the execution and operation of the device. Information system backup is a critical step in ensuring system integrity and availability. If the system fails and there is no backup of the system-level information, a denial of service condition is possible for all who utilize this critical network component.

This control requires the network device to support the organizational central backup process for system-level information associated with the network device. This function may be provided by the network device itself; however, the preferred best practice is a centralized backup rather than each network device performing discrete backups.'
  desc 'check', 'Review the Cisco switch configuration to verify that it is configured to automatically back up its running configuration to a remote server when a change is made. The example configuration below will send the configuration to a SCP server when a configuration change occurs.

Verify that an Embedded Event Manager (EEM) applet is configured to trigger on the syslog message "%SYS-5-CONFIG_I".

Verify the EEM applet contains an action to copy the running configuration to a secure server (e.g., SCP).

Verify the command authorization bypass is present within the applet to ensure it executes correctly under AAA.

Verify the global command file prompt quiet is configured to prevent the applet from timing out.

Verify the authentication method used for the file transfer:

The command "copy running-config scp://<username>@<x.x.x.x>/<path_on_server>/$_info_routername-running-config".

Note: The absence of a password indicates the use of secure public/private key authentication.

If the Cisco switch is not configured to conduct automated backups of the configuration when changes occur, or if it does so using an insecure method like a cleartext password, this is a finding.'
  desc 'fix', 'Configure the Cisco switch to send the configuration to an SCP server when a configuration change occurs. The recommended and most secure method is to use public/private key authentication.

SW4(config)# ip scp server enable
SW4(config)# file prompt quiet
SW4(config)# event manager applet BACKUP_CONFIG
SW4(config-applet)# event syslog pattern "%SYS-5-CONFIG_I"
SW4(config-applet)# action 1 cli command "enable"
SW4(config-applet)# action 2 info type routername
SW4(config-applet)# action 3 cli command "copy running-config scp://<username>@<x.x.x.x>/<path_on_server>/$_info_routername-running-config"
SW4(config-applet)# action 4 syslog priority informational msg "Configuration backup executed for $_info_routername"
SW4(config-applet)# authorization bypass
SW4(config-applet)# end'
  impact 0.5
  tag check_id: 'C-22281r1186355_chk'
  tag severity: 'medium'
  tag gid: 'V-220566'
  tag rid: 'SV-220566r1186357_rule'
  tag stig_id: 'CISC-ND-001410'
  tag gtitle: 'SRG-APP-000516-NDM-000340'
  tag fix_id: 'F-22270r1186356_fix'
  tag 'documentable'
  tag legacy: ['SV-110587', 'V-101483']
  tag cci: ['CCI-000366', 'CCI-000537']
  tag nist: ['CM-6 b', 'CP-9 (b)']

  evidence = ndm_evidence
  describe 'Automatic off-device configuration backup' do
    it 'runs an authorized, noninteractive, secure copy when the configuration changes' do
      issue = NdmCrypto.backup_issue(evidence.config)
      expect(issue).to be_nil, issue
    end
  end
end

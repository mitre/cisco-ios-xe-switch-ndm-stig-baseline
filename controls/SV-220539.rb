# frozen_string_literal: true

control 'SV-220539' do
  title 'The Cisco switch must be configured to enforce password complexity by requiring that at least one lowercase character be used.'
  desc 'Use of a complex password helps to increase the time and resources required to compromise the password. Password complexity, or strength, is a measure of the effectiveness of a password in resisting attempts at guessing and brute-force attacks.

Password complexity is one factor of several that determine how long it takes to crack a password. The more complex the password, the greater the number of possible combinations that need to be tested before the password is compromised.

Multifactor authentication (MFA) is required for all administrative and user accounts on network devices, except for an account of last resort and (where applicable) a root account. Passwords should only be used when MFA using PKI is not available, and for the account of last resort and root account.'
  desc 'check', 'Review the Cisco switch configuration to verify that it is compliant with this requirement as shown in the example below:

aaa new-model
!
!
aaa common-criteria policy PASSWORD_POLICY
lower-case 1

If the Cisco switch is not configured to enforce password complexity by requiring that at least one lowercase character be used, this is a finding.'
  desc 'fix', 'Configure the Cisco switch to enforce password complexity by requiring that at least one lowercase character be used as shown in the example below:

SW1(config)#aaa common-criteria policy PASSWORD_POLICY
SW1(config-cc-policy)#lower-case 1
SW1(config-cc-policy)#exit'
  impact 0.5
  tag check_id: 'C-22254r991916_chk'
  tag severity: 'medium'
  tag gid: 'V-220539'
  tag rid: 'SV-220539r991918_rule'
  tag stig_id: 'CISC-ND-000580'
  tag gtitle: 'SRG-APP-000167-NDM-000255'
  tag fix_id: 'F-22243r991917_fix'
  tag 'documentable'
  tag legacy: ['SV-110533', 'V-101429']
  tag cci: ['CCI-004066']
  tag nist: ['IA-5 (1) (h)']

  policies = cisco_ios_running_config.sections('aaa common-criteria policy')

  describe 'Common Criteria password policies' do
    it 'requires at least 1 lowercase character in every policy' do
      offenders = policies.filter_map do |policy|
        count = policy.value_of('lower-case')
        next if count.to_i >= 1

        "#{policy.value} (lower-case #{count || 'not configured'})"
      end
      expect(offenders).to be_empty, "Policies must require at least 1 lowercase character: #{offenders.join(', ')}"
    end
  end
end

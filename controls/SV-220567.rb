# frozen_string_literal: true

control 'SV-220567' do
  title 'The Cisco switch must be configured to obtain its public key certificates from an appropriate certificate policy through an approved service provider.'
  desc 'For user certificates, each organization obtains certificates from an approved, shared service provider, as required by OMB policy. For federal agencies operating a legacy public key infrastructure cross-certified with the Federal Bridge Certification Authority at medium assurance or higher, this Certification Authority (CA) will suffice.'
  desc 'check', "Note: This requirement is not applicable if the router or switch does not have any public key certificates.

Review the switch configuration to determine if a CA trust point has been configured. The CA trust point will contain the URL of the CA in which the switch has enrolled with. Verify this is a DOD or DOD-approved CA. This will ensure the switch has enrolled and received a certificate from a trusted CA. The CA trust point configuration would look similar to the example below:

crypto pki trustpoint CA_X
 enrollment url http://trustpoint1.example.com

Note: A remote end-point's certificate will always be validated by the switch by verifying the signature of the CA on the certificate using the CA's public key, which is contained in the switch's certificate it received at enrollment.

If the Cisco switch is not configured to obtain its public key certificates from an appropriate certificate policy through an approved service provider, this is a finding."
  desc 'fix', 'Configure the switch to obtain its public key certificates from an appropriate certificate policy through an approved service provider as show in the example below:

SW2(ca-trustpoint)#enrollment url http://trustpoint1.example.com'
  impact 0.5
  tag check_id: 'C-22282r991925_chk'
  tag severity: 'medium'
  tag gid: 'V-220567'
  tag rid: 'SV-220567r991926_rule'
  tag stig_id: 'CISC-ND-001440'
  tag gtitle: 'SRG-APP-000516-NDM-000344'
  tag fix_id: 'F-22271r508646_fix'
  tag 'documentable'
  tag legacy: ['SV-110589', 'V-101485']
  tag cci: ['CCI-001159', 'CCI-004909']
  tag nist: ['SC-17 a', 'SC-17 b']

  evidence = ndm_evidence
  providers = input('approved_pki_providers')
  certificates = nil
  collection_error = nil
  only_if('The switch has no public key certificates.', impact: 0.0) do
    certificates ||= NdmCrypto.certificate_inventory(evidence.show('show crypto pki certificates'))
    raise 'Certificate inventory disagrees with the configured certificate chains.' if certificates.empty? && evidence.config.sections('crypto pki certificate chain').any? { |chain| chain.lines.any? { |line| line.start_with?('certificate ') } }

    !certificates.empty?
  rescue StandardError => e
    collection_error = e
    true
  end
  describe 'Certificate enrollment and issuer approval' do
    it 'enrolls each certificate with a provider approved for the applicable policy' do
      raise collection_error if collection_error

      enrollments = evidence.config.sections('crypto pki trustpoint').to_h do |trustpoint|
        [trustpoint.value, trustpoint.value_of('enrollment url')]
      end
      issued = certificates.flat_map { |issuer, names| names.map { |name| [issuer, enrollments[name]] } }
      expect(issued.none? { |_issuer, url| url.to_s.empty? }).to be(true), 'A certificate trustpoint has no CA enrollment URL.'
      evidence.manual_review 'Supply approved_pki_providers with the approved issuing CA, enrollment URL and policy reference.' if providers.empty?
      approved = providers.select { |p| !p['issuer'].to_s.strip.empty? && !p['policy'].to_s.strip.empty? }
      expect(enrollments.values.compact - approved.map { |p| p['enrollment_url'] }).to be_empty, 'A configured trustpoint has an unapproved CA enrollment URL.'
      issued.each do |issuer, url|
        expect(approved.any? { |p| p['issuer'] == issuer && p['enrollment_url'] == url }).to be(true), 'A certificate has an unapproved issuing CA or enrollment URL.'
      end
    end
  end
end

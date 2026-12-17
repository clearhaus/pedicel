require 'pedicel/validator'
require 'lib/pedicel/validator/helper'

describe Pedicel::Validator::TokenData do
  let(:token_data_h) { JSON.parse(token.unencrypted_data.to_hash.to_json) }
  let(:validator) { Pedicel::Validator::TokenData.new(token_data_h.to_hash) }

  describe '#valid?' do
    it 'relies on #validate' do
      return_value = 'return_value'
      expect(validator).to receive(:validate).and_return(return_value)
      expect(validator.valid?).to equal return_value
    end
  end

  describe '#validate' do
    context 'can be happy' do
      it 'does not err on a valid token' do
        expect{validator.validate}.to_not raise_error
      end

      it 'is truthy for a valid token' do
        expect(validator.validate).to be_truthy
      end
    end

    # Valid JSON, but without any of the fields, or not even an object.
    [{}, [], [1], 'string', 1, nil].each do |input|
      context "given #{input.inspect}" do
        let(:validator) { Pedicel::Validator::TokenData.new(input) }

        it 'raises Pedicel::Validator::Error' do
          expect { validator.validate }.to raise_error(Pedicel::Validator::Error)
        end

        it 'is not valid' do
          expect(validator.valid?).to be false
        end

        it 'lists the missing fields' do
          expect(validator.errors_formatted).to include(/is missing/)
        end
      end
    end
  end
end

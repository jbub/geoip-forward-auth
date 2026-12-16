package geoiperr

type countryCodeError string

const ErrCountryCodeNotFound countryCodeError = "country code not found"

func (err countryCodeError) Error() string {
	return string(err)
}

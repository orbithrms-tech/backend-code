// Package pagination is the shared page request/response shape for every list endpoint.
package pagination

import (
	"strconv"

	"github.com/gin-gonic/gin"
)

type Page struct {
	Page int
	Size int
}

func Parse(c *gin.Context) Page {
	p, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	s, _ := strconv.Atoi(c.DefaultQuery("pageSize", "20"))
	if p < 1 {
		p = 1
	}
	if s < 1 || s > 200 {
		s = 20
	}
	return Page{Page: p, Size: s}
}

func (p Page) Limit() int  { return p.Size }
func (p Page) Offset() int { return (p.Page - 1) * p.Size }

type List[T any] struct {
	Items    []T   `json:"items"`
	Total    int64 `json:"total"`
	Page     int   `json:"page"`
	PageSize int   `json:"pageSize"`
}

func Wrap[T any](items []T, total int64, p Page) List[T] {
	if items == nil {
		items = []T{}
	}
	return List[T]{Items: items, Total: total, Page: p.Page, PageSize: p.Size}
}
